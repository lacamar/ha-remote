use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ha_remote::{
    AUTH_SOCKET, Config, Result, error, info, load_config, py_round, run_timeout, utc_now_iso, warn,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Notify, mpsc, oneshot};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry::WlRegistry, wl_seat::WlSeat};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, delegate_noop};
use wayland_protocols::ext::idle_notify::v1::client::ext_idle_notification_v1::{
    self, ExtIdleNotificationV1,
};
use wayland_protocols::ext::idle_notify::v1::client::ext_idle_notifier_v1::ExtIdleNotifierV1;

const COOLDOWN_S: Duration = Duration::from_secs(5);
const POLL_S: Duration = Duration::from_secs(5);
const CONFIRM_WINDOW_S: Duration = Duration::from_secs(20);
const IDLE_AFTER_MS: u32 = 120_000;
const UNLOCK_HOLD_S: Duration = Duration::from_secs(20);
const EPOCH: &str = "1970-01-01T00:00:00+00:00";

fn kbd_save() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
        .join("ha-remote-kbd")
}

fn first(dir: &str, pick: impl Fn(&str, &Path) -> bool) -> Option<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .collect();
    paths.sort();
    paths.into_iter().find(|p| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        !name.starts_with('.') && pick(name, p)
    })
}

fn supply_type(p: &Path, want: &str) -> bool {
    read(p.join("type")).as_deref() == Some(want)
}

fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
}

fn percent(device: Option<&Path>) -> Option<i64> {
    let device = device?;
    let cur: i64 = read(device.join("brightness"))?.parse().ok()?;
    let top: i64 = read(device.join("max_brightness"))?.parse().ok()?;
    (top != 0).then(|| py_round(cur as f64 * 100.0 / top as f64))
}

async fn run_any(cmd: &[&str]) -> io::Result<Output> {
    #[cfg(test)]
    if let Some(out) = tests::fake_run(cmd) {
        return out;
    }
    run_timeout(cmd, Duration::from_secs(10)).await
}

async fn run(cmd: &[&str]) -> io::Result<Output> {
    let out = run_any(cmd).await?;
    if out.status.success() {
        return Ok(out);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let tail: Vec<&str> = stderr.trim().lines().rev().take(3).collect();
    let tail: Vec<&str> = tail.into_iter().rev().collect();
    Err(io::Error::other(format!(
        "{} failed ({}): {}",
        cmd.join(" "),
        out.status,
        tail.join(" | ")
    )))
}

async fn stdout(cmd: &[&str]) -> io::Result<String> {
    run_any(cmd)
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

async fn noctalia_status() -> Result<Value> {
    Ok(serde_json::from_str(
        &stdout(&["noctalia", "msg", "status"]).await?,
    )?)
}

/// The level of an `ha_remote_cmd` event: fan percentage, else light brightness 0–255.
fn level(data: &Value) -> std::result::Result<Option<i64>, String> {
    let given = |k| {
        data.get(k)
            .filter(|v| !(v.is_null() || *v == "" || *v == "None"))
            .map(|v| {
                v.as_f64()
                    .ok_or_else(|| format!("{k} is not a number: {v}"))
            })
    };
    let pct = if let Some(p) = given("percentage") {
        p?
    } else if let Some(b) = given("brightness") {
        b? * 100.0 / 255.0
    } else {
        return Ok(None);
    };
    Ok(Some(py_round(pct).max(1)))
}

fn checksum(report: &mut [u8; 64]) {
    report[3] = report[4..].iter().fold(0u8, |a, b| a.wrapping_add(*b));
}

fn frame(key: u8, cmd: u8, fields: &[u8]) -> [u8; 64] {
    let mut r = [0u8; 64];
    r[0] = 0x55;
    r[1] = cmd;
    for (i, b) in fields.iter().enumerate() {
        r[4 + i] = b ^ key;
    }
    r
}

fn nuphy_xfer(f: &mut File, report: &mut [u8; 64]) -> io::Result<[u8; 64]> {
    checksum(report);
    let mut out = vec![0];
    out.extend_from_slice(report);
    f.write_all(&out)?;
    loop {
        let mut pfd = libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd is one valid pollfd for an open fd.
        match unsafe { libc::poll(&mut pfd, 1, 1000) } {
            n if n < 0 => return Err(io::Error::last_os_error()),
            0 => return Err(io::ErrorKind::TimedOut.into()),
            _ => {}
        }
        let mut reply = [0u8; 64];
        let n = f.read(&mut reply)?;
        if n > 1 && reply[1] == report[1] {
            return Ok(reply);
        }
    }
}

fn nuphy_set(level: Option<i64>) -> bool {
    let Some(level) = level else { return false };
    let Ok(dir) = std::fs::read_dir("/dev/input/by-id") else {
        return false;
    };
    let mut reached = false;
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // The dongle doesn't relay backlight commands to the keyboard.
        if !name.starts_with("usb-NuPhy")
            || !name.ends_with("-if03-hidraw")
            || name.contains("Dongle")
        {
            continue;
        }
        let Ok(mut f) = OpenOptions::new().read(true).write(true).open(entry.path()) else {
            continue;
        };
        let mut attempt = || -> io::Result<()> {
            let mut hello = [0u8; 64];
            hello[0] = 0x55;
            hello[1] = 0xee;
            File::open("/dev/urandom")?.read_exact(&mut hello[8..])?;
            let key = nuphy_xfer(&mut f, &mut hello)?[4];
            let mut apply = frame(key, 0xd5, &[0x11, 0, 0, 0]);
            nuphy_xfer(&mut f, &mut apply)?;
            nuphy_xfer(&mut f, &mut frame(key, 0xd6, &[1, 1, 0, 1, level as u8]))?;
            nuphy_xfer(&mut f, &mut apply)?;
            Ok(())
        };
        if attempt().is_ok() {
            reached = true;
        }
    }
    reached
}

fn smc(name: &str) -> Vec<(String, i64)> {
    let mut out: Vec<(String, i64)> = Vec::new();
    let Ok(dir) = std::fs::read_dir("/sys/class/hwmon") else {
        return out;
    };
    let mut hwmons: Vec<PathBuf> = dir
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("hwmon"))
        .map(|e| e.path())
        .collect();
    hwmons.sort();
    for hwmon in hwmons {
        if read(hwmon.join("name")).as_deref() != Some(name) {
            continue;
        }
        let Ok(files) = std::fs::read_dir(&hwmon) else {
            continue;
        };
        let mut labels: Vec<String> = files
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with("_label") && !n.starts_with('.'))
            .collect();
        labels.sort();
        for file in labels {
            let input = hwmon.join(file.replace("_label", "_input"));
            let (Some(label), Some(Ok(value))) = (
                read(hwmon.join(&file)),
                read(input).map(|v| v.parse::<i64>()),
            ) else {
                continue;
            };
            match out.iter_mut().find(|(l, _)| *l == label) {
                Some(slot) => slot.1 = value,
                None => out.push((label, value)),
            }
        }
    }
    out
}

/// Entity, state and attributes for one SMC reading, if it is a fan or a temperature.
fn smc_entity(prefix: &str, name: &str, label: &str, value: i64) -> Option<(String, Value, Value)> {
    let lower = label.to_lowercase().replace(['/', ' '], "_");
    let key = lower.strip_suffix("_temperature").unwrap_or(&lower);
    let key = key.strip_suffix("_temp").unwrap_or(key);
    if label.starts_with("Fan") {
        Some((
            format!("sensor.{prefix}_{key}"),
            json!(value),
            json!({"friendly_name": format!("{name} {}", label.to_lowercase()), "unit_of_measurement": "RPM",
                   "icon": "mdi:fan", "state_class": "measurement"}),
        ))
    } else if label.contains("Temp") || label.contains("Hotspot") {
        // round(value / 1000, 1): correctly rounded like Python's.
        let temp: f64 = format!("{:.1}", value as f64 / 1000.0).parse().ok()?;
        Some((
            format!("sensor.{prefix}_{key}_temp"),
            json!(temp),
            json!({"friendly_name": format!("{name} {label}"), "device_class": "temperature",
                   "unit_of_measurement": "°C", "state_class": "measurement"}),
        ))
    } else {
        None
    }
}

#[derive(Clone, Copy)]
enum Action {
    Suspend,
    PowerOff,
    NextTrack,
    StartJob,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Action::Suspend => "suspend",
            Action::PowerOff => "power_off",
            Action::NextTrack => "next_track",
            Action::StartJob => "start_job",
        }
    }
}

struct Devices {
    screen: Option<PathBuf>,
    kbd: Option<PathBuf>,
    battery: Option<PathBuf>,
    ac: Option<PathBuf>,
}

struct State {
    busy: HashSet<String>,
    last_run: HashMap<String, Instant>,
    armed_at: Option<Instant>,
    job_started: Option<Instant>,
    job_was_active: bool,
    job_cancelled: bool,
    screen_off: bool,
    unlocking_until: Option<Instant>,
    screen_level: i64,
    kbd_level: i64,
    active: bool,
    locked: bool,
}

struct Snapshot {
    locked: bool,
    screen: Option<i64>,
    keyboard: Option<i64>,
    power: Option<i64>,
    job: bool,
    battery: Option<(Option<String>, Option<String>)>,
    plugged: Option<bool>,
    music: String,
    volume: Option<i64>,
    artist: Option<String>,
    title: Option<String>,
}

type Reply = std::result::Result<Value, String>;

struct Remote {
    player: String,
    job_unit: String,
    prefix: String,
    name: String,
    hwmon: String,
    locked_entity: String,
    job_entity: String,
    actions: Vec<(String, Action, Duration)>,
    dev: Devices,
    st: Mutex<State>,
    sent: Mutex<HashMap<String, Value>>,
    poll_now: Notify,
    to_auth: mpsc::UnboundedSender<Value>,
    linked: AtomicBool,
    ids: AtomicU64,
    pending: Mutex<HashMap<u64, oneshot::Sender<Reply>>>,
    idle: AtomicBool,
}

impl Remote {
    fn new(cfg: &Config, to_auth: mpsc::UnboundedSender<Value>) -> Remote {
        let prefix = cfg.prefix();
        let e = |domain: &str, obj: &str| format!("{domain}.{prefix}_{obj}");
        let job_entity = e("input_boolean", "job");
        Remote {
            player: cfg.player.clone(),
            job_unit: cfg.job_unit.clone(),
            name: cfg.name(),
            hwmon: cfg.hwmon.clone(),
            locked_entity: e("binary_sensor", "locked"),
            actions: vec![
                (e("input_boolean", "suspend"), Action::Suspend, COOLDOWN_S),
                (
                    e("input_boolean", "power_off"),
                    Action::PowerOff,
                    Duration::from_secs(1),
                ),
                (
                    e("input_boolean", "next_track"),
                    Action::NextTrack,
                    Duration::from_secs(1),
                ),
                (job_entity.clone(), Action::StartJob, COOLDOWN_S),
            ],
            job_entity,
            dev: Devices {
                screen: first("/sys/class/backlight", |_, _| true),
                kbd: first("/sys/class/leds", |n, _| n.contains("kbd_backlight")),
                battery: first("/sys/class/power_supply", |_, p| supply_type(p, "Battery")),
                ac: first("/sys/class/power_supply", |_, p| supply_type(p, "Mains")),
            },
            st: Mutex::new(State {
                busy: HashSet::new(),
                last_run: HashMap::new(),
                armed_at: None,
                job_started: None,
                job_was_active: false,
                job_cancelled: false,
                screen_off: false,
                unlocking_until: None,
                screen_level: 70,
                kbd_level: 50,
                active: true,
                locked: false,
            }),
            sent: Mutex::new(HashMap::new()),
            poll_now: Notify::new(),
            to_auth,
            linked: AtomicBool::new(false),
            ids: AtomicU64::new(0),
            pending: Mutex::default(),
            idle: AtomicBool::new(false),
            prefix,
        }
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sent(&self) -> MutexGuard<'_, HashMap<String, Value>> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn pending(&self) -> MutexGuard<'_, HashMap<u64, oneshot::Sender<Reply>>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tell_auth(&self, msg: Value) {
        let _ = self.to_auth.send(msg);
    }

    fn presence(self: &Arc<Self>, active: bool) {
        self.st().active = active;
        self.tell_auth(json!({"type": "presence", "active": active}));
        if active {
            // niri powers monitors back on at the first input.
            self.st().screen_off = false;
            self.poll_now.notify_one();
            let this = self.clone();
            tokio::spawn(async move {
                if let Ok(status) = noctalia_status().await
                    && status["locked"] == true
                {
                    this.tell_auth(json!({"type": "lockscreen"}));
                }
            });
        }
    }

    async fn set_percent(&self, device: &Path, pct: i64) -> io::Result<()> {
        let pct = pct.clamp(0, 100);
        // Via UPower, so noctalia's OSD and cached level follow.
        if self.dev.kbd.as_deref() == Some(device) {
            run(&[
                "noctalia",
                "msg",
                "keyboard-backlight-set",
                &pct.to_string(),
            ])
            .await?;
        } else {
            let name = device
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            run(&["brightnessctl", "-d", &name, "set", &format!("{pct}%")]).await?;
        }
        Ok(())
    }

    async fn kbd_off(&self) -> io::Result<()> {
        let Some(kbd) = self.dev.kbd.as_deref() else {
            return Ok(());
        };
        // Save only once, or a second lock would save 0 and unlock would restore darkness.
        let save = kbd_save();
        if !save.exists() {
            std::fs::write(&save, percent(Some(kbd)).unwrap_or(0).to_string())?;
        }
        self.set_percent(kbd, 0).await
    }

    async fn kbd_restore(&self) -> io::Result<()> {
        let save = kbd_save();
        let (Some(value), Some(kbd)) = (read(&save), self.dev.kbd.as_deref()) else {
            return Ok(());
        };
        let _ = std::fs::remove_file(&save);
        if !value.is_empty()
            && value.chars().all(|c| c.is_ascii_digit())
            && let Ok(v) = value.parse()
        {
            self.set_percent(kbd, v).await?;
        }
        Ok(())
    }

    async fn lock(&self) -> Result<()> {
        if noctalia_status().await?["locked"] == true {
            info!("already locked: screen and keyboard off");
        } else {
            info!("locking");
            run(&["noctalia", "msg", "session", "lock"]).await?;
            tokio::time::sleep(Duration::from_millis(1500)).await;
            if noctalia_status().await?["locked"] != true {
                return Err("noctalia did not lock: screen left on".into());
            }
        }
        run(&["niri", "msg", "action", "power-off-monitors"]).await?;
        self.st().screen_off = true;
        Ok(self.kbd_off().await?)
    }

    async fn unlock(&self) -> Result<()> {
        if noctalia_status().await?["locked"] != true {
            info!("unlock: not locked");
            return Ok(());
        }
        info!("unlock: submitting the lock screen for phone approval");
        self.tell_auth(json!({"type": "hold", "s": UNLOCK_HOLD_S.as_secs()}));
        self.st().unlocking_until = Some(Instant::now() + UNLOCK_HOLD_S);
        self.poll_now.notify_one();
        run(&["niri", "msg", "action", "power-on-monitors"]).await?;
        self.st().screen_off = false;
        tokio::time::sleep(Duration::from_millis(500)).await;
        if noctalia_status().await?["locked"] != true {
            return Ok(());
        }
        run(&[
            "wtype",
            "-M",
            "ctrl",
            "a",
            "-m",
            "ctrl",
            "-k",
            "BackSpace",
            "-k",
            "Return",
        ])
        .await?;
        Ok(())
    }

    async fn suspend(&self) -> Result<()> {
        info!("suspending");
        self.say_offline().await;
        self.unless_failed(run(&["systemctl", "suspend"]).await)
            .await
    }

    async fn power_off(&self) -> Result<()> {
        let armed = {
            let mut st = self.st();
            let fresh = st.armed_at.is_none_or(|t| t.elapsed() > CONFIRM_WINDOW_S);
            if fresh {
                st.armed_at = Some(Instant::now());
            }
            fresh
        };
        if armed {
            info!("power off armed");
            return self
                .notify(
                    &format!("{} power off", self.name),
                    &format!(
                        "Press again within {} s to power off.",
                        CONFIRM_WINDOW_S.as_secs()
                    ),
                )
                .await;
        }
        info!("powering off");
        self.say_offline().await;
        self.unless_failed(run(&["systemctl", "poweroff"]).await)
            .await
    }

    async fn unless_failed(&self, result: io::Result<Output>) -> Result<()> {
        if result.is_err() {
            self.say_last_seen(json!(utc_now_iso())).await;
        }
        result.map(drop).map_err(Into::into)
    }

    async fn next_track(&self) -> Result<()> {
        run(&["playerctl", "-p", &self.player, "next"]).await?;
        Ok(())
    }

    async fn pause_music(&self) -> Result<()> {
        for player in stdout(&["playerctl", "-l"]).await?.split_whitespace() {
            run_any(&["playerctl", "-p", player, "pause"]).await?;
        }
        Ok(())
    }

    async fn job_active(&self) -> io::Result<bool> {
        if self.job_unit.is_empty() {
            return Ok(false);
        }
        let state = stdout(&["systemctl", "--user", "is-active", &self.job_unit]).await?;
        Ok(matches!(state.trim(), "active" | "activating"))
    }

    async fn start_job(&self) -> Result<()> {
        if self.job_active().await? {
            return Ok(());
        }
        info!("starting {}", self.job_unit);
        {
            let mut st = self.st();
            st.job_started = Some(Instant::now());
            st.job_was_active = true;
        }
        run(&["systemctl", "--user", "start", "--no-block", &self.job_unit]).await?;
        Ok(())
    }

    async fn cancel_job(&self) -> Result<()> {
        if !self.job_active().await? {
            return Ok(());
        }
        info!("cancelling {}", self.job_unit);
        self.st().job_cancelled = true;
        run(&["systemctl", "--user", "stop", "--no-block", &self.job_unit]).await?;
        Ok(())
    }

    async fn act(&self, action: Action) -> Result<()> {
        match action {
            Action::Suspend => self.suspend().await,
            Action::PowerOff => self.power_off().await,
            Action::NextTrack => self.next_track().await,
            Action::StartJob => self.start_job().await,
        }
    }

    async fn command(
        &self,
        target: Option<&str>,
        cmd: Option<&str>,
        pct: Option<i64>,
    ) -> Result<()> {
        match target {
            Some("session") => {
                return match cmd {
                    Some("lock") => self.lock().await,
                    Some("unlock") => self.unlock().await,
                    _ => Ok(()),
                };
            }
            Some("music") => {
                if cmd == Some("off") {
                    return self.pause_music().await;
                }
                if cmd == Some("level") {
                    let pct = pct.ok_or("level without a percentage")?;
                    run(&[
                        "playerctl",
                        "-p",
                        &self.player,
                        "volume",
                        &format!("{:.2}", pct as f64 / 100.0),
                    ])
                    .await?;
                }
                run(&["playerctl", "-p", &self.player, "play"]).await?;
                return Ok(());
            }
            _ => {}
        }
        let screen = target == Some("screen");
        let device = match target {
            Some("screen") => self.dev.screen.as_deref(),
            Some("keyboard") => self.dev.kbd.as_deref(),
            _ => None,
        };
        let Some(device) = device else { return Ok(()) };
        if cmd == Some("off") {
            if screen {
                run(&["niri", "msg", "action", "power-off-monitors"]).await?;
                self.st().screen_off = true;
            } else {
                self.set_percent(device, 0).await?;
            }
            return Ok(());
        }
        if screen {
            run(&["niri", "msg", "action", "power-on-monitors"]).await?;
            self.st().screen_off = false;
        }
        if pct.is_some() || percent(Some(device)).unwrap_or(0) == 0 {
            let last = {
                let st = self.st();
                if screen {
                    st.screen_level
                } else {
                    st.kbd_level
                }
            };
            self.set_percent(device, pct.unwrap_or(last)).await?;
        }
        Ok(())
    }

    async fn polkit_panel(&self, submit: bool) -> Result<()> {
        let status = noctalia_status().await?;
        // Keys would go to the lock screen instead.
        if status["locked"] == true
            || status.get("activePanelId").and_then(Value::as_str) != Some("polkit")
        {
            return Ok(());
        }
        if submit {
            // The OnDemand panel only gets keys while its output is focused.
            let layers: Value =
                serde_json::from_str(&stdout(&["niri", "msg", "-j", "layers"]).await?)?;
            let output = layers
                .as_array()
                .into_iter()
                .flatten()
                .find(|la| la["namespace"] == "noctalia-panel")
                .and_then(|la| la["output"].as_str())
                .filter(|o| !o.is_empty());
            if let Some(output) = output {
                run(&["niri", "msg", "action", "focus-monitor", output]).await?;
            }
            // A window still holding focus (e.g. fullscreen over a top-layer panel) would get the keys.
            if stdout(&["niri", "msg", "-j", "focused-window"])
                .await?
                .trim()
                != "null"
            {
                warn!("polkit: panel has no keyboard focus; use a floating polkit panel");
                return Ok(());
            }
            // The panel ignores an empty submit; the approval is what authenticates, not this text.
            run(&["wtype", "x", "-k", "Return"]).await?;
        } else {
            run(&["noctalia", "msg", "panel-close", "polkit"]).await?;
        }
        Ok(())
    }

    async fn snapshot(&self) -> Result<Snapshot> {
        let status = noctalia_status().await?;
        let hwmon = self.hwmon.clone();
        let power = tokio::task::spawn_blocking(move || smc(&hwmon))
            .await?
            .into_iter()
            .find(|(l, _)| l == "Total System Power")
            .map(|(_, v)| v);
        let music = if self.player.is_empty() {
            String::new()
        } else {
            stdout(&["playerctl", "-p", &self.player, "status"])
                .await?
                .trim()
                .to_owned()
        };
        let mut snap = Snapshot {
            locked: status["locked"] == true,
            screen: percent(self.dev.screen.as_deref()),
            keyboard: percent(self.dev.kbd.as_deref()),
            power: power.map(|p| py_round(p as f64 / 1e6)),
            job: self.job_active().await?,
            battery: self
                .dev
                .battery
                .as_ref()
                .map(|b| (read(b.join("capacity")), read(b.join("status")))),
            plugged: self
                .dev
                .ac
                .as_ref()
                .map(|ac| read(ac.join("online")).as_deref() == Some("1")),
            music: if music.is_empty() {
                "Off".into()
            } else {
                music.clone()
            },
            volume: None,
            artist: None,
            title: None,
        };
        if !music.is_empty() {
            let volume = stdout(&["playerctl", "-p", &self.player, "volume"]).await?;
            let volume = volume.trim();
            if !volume.is_empty() {
                let v: f64 = volume.parse()?;
                if !v.is_finite() {
                    return Err(format!("cannot convert float {volume} to integer").into());
                }
                snap.volume = Some(py_round(v * 100.0));
            }
            let meta = stdout(&[
                "playerctl",
                "-p",
                &self.player,
                "metadata",
                "--format",
                "{{artist}}\t{{title}}",
            ])
            .await?;
            let (artist, title) = meta.trim().split_once('\t').unwrap_or((meta.trim(), ""));
            snap.artist = Some(artist.into());
            snap.title = Some(title.into());
        }
        Ok(snap)
    }

    async fn ha_within<T>(fut: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::time::timeout(Duration::from_secs(10), fut).await?
    }

    async fn notify(&self, title: &str, message: &str) -> Result<()> {
        Self::ha_within(self.ha(json!({"notify": {"title": title, "message": message}})))
            .await
            .map(drop)
    }

    async fn say_offline(&self) {
        self.say_last_seen(json!(EPOCH)).await;
    }

    async fn say_last_seen(&self, when: Value) {
        let entity = format!("sensor.{}_last_seen", self.prefix);
        if let Err(e) =
            Self::ha_within(self.post_state(&entity, when, json!({"device_class": "timestamp"})))
                .await
        {
            warn!("last seen notice failed: {e}");
        }
    }

    /// One HA operation, run by ha-remote-auth: it holds the only token.
    async fn ha(&self, op: Value) -> Result<Value> {
        if !self.linked.load(Ordering::Relaxed) {
            return Err("ha-remote-auth is not running".into());
        }
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending().insert(id, tx);
        self.tell_auth(json!({"type": "ha", "id": id, "op": op}));
        let reply = tokio::time::timeout(Duration::from_secs(15), rx).await;
        self.pending().remove(&id);
        match reply {
            Ok(Ok(r)) => Ok(r?),
            Ok(Err(_)) => Err("ha-remote-auth disconnected".into()),
            Err(_) => Err("ha-remote-auth timed out".into()),
        }
    }

    async fn toggle(&self, entity_id: &str, on: bool) -> Result<()> {
        self.ha(json!({"toggle": {"entity_id": entity_id, "on": on}}))
            .await
            .map(drop)
    }

    async fn post_state(&self, entity_id: &str, state: Value, attributes: Value) -> Result<()> {
        let body = json!({"entity_id": entity_id, "state": state, "attributes": attributes});
        if self.sent().get(entity_id) == Some(&body) {
            return Ok(());
        }
        self.ha(json!({ "state": body })).await?;
        self.sent().insert(entity_id.to_owned(), body);
        Ok(())
    }

    async fn call(self: Arc<Self>, entity_id: String) {
        let Some(&(_, action, cooldown)) = self.actions.iter().find(|(e, _, _)| *e == entity_id)
        else {
            return;
        };
        if !self.st().busy.insert(entity_id.clone()) {
            return;
        }
        let ready = {
            let mut st = self.st();
            let ready = st
                .last_run
                .get(&entity_id)
                .is_none_or(|t| t.elapsed() >= cooldown);
            if ready {
                st.last_run.insert(entity_id.clone(), Instant::now());
            }
            ready
        };
        if ready {
            if let Err(e) = self.act(action).await {
                error!("{} failed: {e}", action.name());
            }
        } else {
            warn!("{} ignored: cooldown", action.name());
        }
        self.st().busy.remove(&entity_id);
        self.poll_now.notify_one();
    }

    async fn commands(self: Arc<Self>, mut queue: mpsc::UnboundedReceiver<Value>) {
        while let Some(data) = queue.recv().await {
            let result = match level(&data) {
                Err(e) => Err(e.into()),
                Ok(pct) => {
                    self.command(
                        data.get("target").and_then(Value::as_str),
                        data.get("cmd").and_then(Value::as_str),
                        pct,
                    )
                    .await
                }
            };
            if let Err(e) = result {
                error!("command {data} failed: {e}");
            }
            self.poll_now.notify_one();
        }
    }

    fn on_trigger(self: &Arc<Self>, trigger: &Value) {
        let (before, after) = (&trigger["from_state"], &trigger["to_state"]);
        if !(before.is_object() && after.is_object()) {
            return;
        }
        let (before, after) = (&before["state"], &after["state"]);
        if before == "unavailable" {
            return;
        }
        let Some(entity_id) = trigger["entity_id"].as_str().map(str::to_owned) else {
            return;
        };
        if entity_id == self.job_entity {
            if before == "off" && after == "on" {
                tokio::spawn(self.clone().call(entity_id));
            } else if before == "on" && after == "off" {
                // The agent only turns this off itself once the job is gone, so this is the user.
                let this = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = this.cancel_job().await {
                        error!("cancel_job failed: {e}");
                    }
                });
            }
        } else if after == "on" {
            // Momentary: HomeKit's own reset for input_button takes 10 s.
            let this = self.clone();
            let id = entity_id.clone();
            tokio::spawn(async move {
                if let Err(e) = this.toggle(&id, false).await {
                    error!("turn_off {id} failed: {e}");
                }
            });
            tokio::spawn(self.clone().call(entity_id));
        }
    }

    fn reconnected(&self) {
        // HA may have restarted and lost pushed states.
        self.sent().clear();
        self.poll_now.notify_one();
    }

    fn on_auth(self: &Arc<Self>, msg: Value, queue: &mpsc::UnboundedSender<Value>) {
        if let Some(id) = msg["id"].as_u64() {
            if let Some(tx) = self.pending().remove(&id) {
                let reply = match msg.get("error") {
                    Some(e) => Err(e.as_str().unwrap_or_default().to_owned()),
                    None => Ok(msg["result"].clone()),
                };
                let _ = tx.send(reply);
            }
            return;
        }
        let this = self.clone();
        match msg["type"].as_str() {
            Some("trigger") => self.on_trigger(&msg["trigger"]),
            Some("cmd") => {
                let _ = queue.send(msg["data"].clone());
            }
            Some("ha_connected") => self.reconnected(),
            Some("polkit") => {
                let submit = msg["submit"] == true;
                tokio::spawn(async move {
                    if let Err(e) = this.polkit_panel(submit).await {
                        error!("polkit_panel failed: {e}");
                    }
                });
            }
            Some("unlock") => {
                tokio::spawn(async move {
                    if let Err(e) = this.unlock().await {
                        error!("unlock failed: {e}");
                    }
                });
            }
            _ => {}
        }
    }

    async fn auth_link(
        self: Arc<Self>,
        mut rx: mpsc::UnboundedReceiver<Value>,
        queue: mpsc::UnboundedSender<Value>,
    ) {
        let mut warned = false;
        loop {
            let stream = match tokio::net::UnixStream::connect(AUTH_SOCKET).await {
                Ok(s) => s,
                Err(e) => {
                    if !warned {
                        warn!("{AUTH_SOCKET}: {e}; is ha-remote-auth running?");
                    }
                    warned = true;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    continue;
                }
            };
            warned = false;
            while rx.try_recv().is_ok() {}
            let (active, locked) = {
                let st = self.st();
                (st.active, st.locked)
            };
            let entities: Vec<&str> = self.actions.iter().map(|(e, _, _)| e.as_str()).collect();
            self.tell_auth(json!({"type": "presence", "active": active}));
            self.tell_auth(json!({"type": "locked", "locked": locked}));
            self.tell_auth(json!({"type": "subscribe", "entities": entities}));
            self.linked.store(true, Ordering::Relaxed);
            info!("connected");
            self.reconnected();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            loop {
                tokio::select! {
                    line = lines.next_line() => {
                        let Ok(Some(line)) = line else { break };
                        let Ok(msg) = serde_json::from_str::<Value>(&line) else { break };
                        self.on_auth(msg, &queue);
                    }
                    Some(msg) = rx.recv() => {
                        if write.write_all(format!("{msg}\n").as_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            self.linked.store(false, Ordering::Relaxed);
            self.pending().clear();
            warn!("disconnected from ha-remote-auth");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn publish(self: &Arc<Self>) -> Result<Snapshot> {
        let s = self.snapshot().await?;
        let changed = {
            let mut st = self.st();
            let changed = s.locked != st.locked;
            st.locked = s.locked;
            changed
        };
        if changed {
            self.tell_auth(json!({"type": "locked", "locked": s.locked}));
        }
        if !s.locked {
            self.kbd_restore().await?;
        }
        let (screen_off, unlocking_until) = {
            let mut st = self.st();
            if let Some(v) = s.screen.filter(|v| *v != 0) {
                st.screen_level = v;
            }
            if let Some(v) = s.keyboard.filter(|v| *v != 0) {
                st.kbd_level = v;
            }
            (st.screen_off, st.unlocking_until)
        };
        let (name, p) = (&self.name, &self.prefix);
        let on_off = |b: bool| if b { "on" } else { "off" };
        self.post_state(&self.locked_entity, json!(on_off(!s.locked)),
            json!({"friendly_name": format!("{name} locked"), "device_class": "lock", "icon": "mdi:monitor-lock",
                   "unlocking": s.locked && unlocking_until.is_some_and(|t| Instant::now() < t)}))
            .await?;
        let idle = self.idle.load(Ordering::Relaxed);
        self.post_state(
            &format!("binary_sensor.{p}_active"),
            json!(on_off(!(s.locked || idle))),
            json!({"friendly_name": format!("{name} in use"), "device_class": "occupancy"}),
        )
        .await?;
        if let Some(plugged) = s.plugged {
            self.post_state(
                &format!("binary_sensor.{p}_plugged_in"),
                json!(on_off(plugged)),
                json!({"friendly_name": format!("{name} plugged in"), "device_class": "plug"}),
            )
            .await?;
        }
        if let Some((battery, battery_state)) = &s.battery {
            self.post_state(
                &format!("sensor.{p}_battery"),
                json!(battery),
                json!({"friendly_name": format!("{name} battery"), "device_class": "battery",
                       "unit_of_measurement": "%", "state_class": "measurement"}),
            )
            .await?;
            self.post_state(&format!("sensor.{p}_battery_state"), json!(battery_state),
                json!({"friendly_name": format!("{name} battery state"), "icon": "mdi:battery-charging"}))
                .await?;
        }
        let screen = if screen_off { Some(0) } else { s.screen };
        self.post_state(&format!("sensor.{p}_screen_brightness"), json!(screen),
            json!({"friendly_name": format!("{name} screen brightness"), "unit_of_measurement": "%"}))
            .await?;
        self.post_state(&format!("sensor.{p}_keyboard_brightness"), json!(s.keyboard),
            json!({"friendly_name": format!("{name} keyboard brightness"), "unit_of_measurement": "%"}))
            .await?;
        self.post_state(
            &format!("sensor.{p}_music"),
            json!(s.music),
            json!({"friendly_name": format!("{name} music"), "icon": "mdi:music",
                   "volume": s.volume, "artist": s.artist, "title": s.title}),
        )
        .await?;
        Ok(s)
    }

    async fn post_smc(&self) -> Result<()> {
        let hwmon = self.hwmon.clone();
        for (label, value) in tokio::task::spawn_blocking(move || smc(&hwmon)).await? {
            if let Some((entity, state, attrs)) =
                smc_entity(&self.prefix, &self.name, &label, value)
            {
                self.post_state(&entity, state, attrs).await?;
            }
        }
        Ok(())
    }

    async fn mirror_job(&self, active: bool) -> Result<()> {
        let (was, started) = {
            let st = self.st();
            (st.job_was_active, st.job_started)
        };
        if active != was && started.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
            if was {
                let out = run_timeout(
                    &[
                        "systemctl",
                        "--user",
                        "show",
                        "-p",
                        "Result",
                        "--value",
                        &self.job_unit,
                    ],
                    Duration::from_secs(10),
                )
                .await?;
                let mut result = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                {
                    let mut st = self.st();
                    if st.job_cancelled {
                        result = "cancelled".into();
                    }
                    st.job_cancelled = false;
                }
                info!("{} finished: {result}", self.job_unit);
                self.ha(json!({"notify": {"title": format!("{} job", self.name),
                                          "message": format!("Finished: {result}")}}))
                    .await?;
            }
            self.st().job_was_active = active;
        }
        if self
            .st()
            .job_started
            .is_none_or(|t| t.elapsed() > Duration::from_secs(10))
            || active
        {
            let on = self
                .ha(json!({"get": {"entity_id": self.job_entity}}))
                .await?
                == "on";
            if on != active && !(self.st().job_cancelled && active) {
                self.st()
                    .last_run
                    .insert(self.job_entity.clone(), Instant::now());
                self.toggle(&self.job_entity, active).await?;
            }
        }
        Ok(())
    }

    async fn sync_nuphy(self: Arc<Self>) {
        let (mut pushed, mut tried): (Option<i64>, Option<i64>) = (None, None);
        let mut tried_at = Instant::now();
        loop {
            let level = percent(self.dev.kbd.as_deref());
            if level != pushed && (level != tried || tried_at.elapsed() > Duration::from_secs(10)) {
                (tried, tried_at) = (level, Instant::now());
                if tokio::task::spawn_blocking(move || nuphy_set(level))
                    .await
                    .unwrap_or(false)
                {
                    pushed = level;
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn poll_once(self: &Arc<Self>, slow: &mut Option<Instant>) -> Result<()> {
        let s = self.publish().await?;
        if slow.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
            *slow = Some(Instant::now());
            let (name, p) = (&self.name, &self.prefix);
            self.post_state(
                &format!("sensor.{p}_power"),
                json!(s.power),
                json!({"friendly_name": format!("{name} power draw"), "device_class": "power",
                       "unit_of_measurement": "W", "state_class": "measurement"}),
            )
            .await?;
            self.post_smc().await?;
            self.post_state(
                &format!("sensor.{p}_last_seen"),
                json!(utc_now_iso()),
                json!({"friendly_name": format!("{name} last seen"), "device_class": "timestamp"}),
            )
            .await?;
        }
        self.mirror_job(s.job).await
    }

    async fn poll(self: Arc<Self>) {
        let mut slow = None;
        let mut last_error: Option<String> = None;
        loop {
            match self.poll_once(&mut slow).await {
                Ok(()) => last_error = None,
                Err(e) => {
                    let err = e.to_string();
                    if last_error.as_ref() != Some(&err) {
                        warn!("poll failed: {err}");
                    }
                    last_error = Some(err);
                }
            }
            if tokio::time::timeout(POLL_S, self.poll_now.notified())
                .await
                .is_ok()
            {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }

    async fn run_forever(self: Arc<Self>, to_auth: mpsc::UnboundedReceiver<Value>) {
        let (input_tx, mut input_rx) = mpsc::unbounded_channel();
        let this = self.clone();
        std::thread::spawn(move || {
            if let Err(e) = idle_watch(this, input_tx) {
                error!("idle watcher stopped: {e}");
            }
            std::process::exit(1);
        });
        let this = self.clone();
        tokio::spawn(async move {
            while let Some(active) = input_rx.recv().await {
                this.presence(active);
            }
        });
        let (queue_tx, queue_rx) = mpsc::unbounded_channel();
        tokio::spawn(self.clone().poll());
        tokio::spawn(self.clone().commands(queue_rx));
        if self.dev.kbd.is_some() {
            tokio::spawn(self.clone().sync_nuphy());
        }
        self.auth_link(to_auth, queue_tx).await;
    }
}

#[derive(Clone, Copy)]
enum Watch {
    Away,
    Touch,
}

struct IdleState {
    remote: Arc<Remote>,
    input: mpsc::UnboundedSender<bool>,
}

impl Dispatch<WlRegistry, GlobalListContents> for IdleState {
    fn event(
        _: &mut Self,
        _: &WlRegistry,
        _: <WlRegistry as wayland_client::Proxy>::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(IdleState: ignore WlSeat);
delegate_noop!(IdleState: ExtIdleNotifierV1);

impl Dispatch<ExtIdleNotificationV1, Watch> for IdleState {
    fn event(
        state: &mut Self,
        _: &ExtIdleNotificationV1,
        event: ext_idle_notification_v1::Event,
        watch: &Watch,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let idled = matches!(event, ext_idle_notification_v1::Event::Idled);
        match watch {
            Watch::Away => state.remote.idle.store(idled, Ordering::Relaxed),
            Watch::Touch => {
                let _ = state.input.send(!idled);
            }
        }
    }
}

fn idle_watch(remote: Arc<Remote>, input: mpsc::UnboundedSender<bool>) -> Result<()> {
    let conn = Connection::connect_to_env()?;
    let (globals, mut queue) = registry_queue_init::<IdleState>(&conn)?;
    let qh = queue.handle();
    let seat: WlSeat = globals.bind(&qh, 1..=1, ())?;
    let notifier: ExtIdleNotifierV1 = globals.bind(&qh, 1..=2, ())?;
    // v2 ignores idle inhibitors, so a playing video does not count as presence.
    let make = |ms, watch| {
        if notifier.version() >= 2 {
            notifier.get_input_idle_notification(ms, &seat, &qh, watch)
        } else {
            notifier.get_idle_notification(ms, &seat, &qh, watch)
        }
    };
    let _away = make(IDLE_AFTER_MS, Watch::Away);
    let _touch = make(1000, Watch::Touch);
    let mut state = IdleState { remote, input };
    loop {
        queue.blocking_dispatch(&mut state)?;
    }
}

#[tokio::main]
async fn main() {
    let cfg = load_config();
    let (tx, rx) = mpsc::unbounded_channel();
    let remote = Arc::new(Remote::new(&cfg, tx));
    remote.run_forever(rx).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ha_remote::HaConfig;
    use std::cell::RefCell;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    thread_local! {
        static RAN: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
    }

    pub(super) fn fake_run(cmd: &[&str]) -> Option<io::Result<Output>> {
        RAN.with_borrow_mut(|ran| {
            let ran = ran.as_mut()?;
            let line = cmd.join(" ");
            let stdout = match line.as_str() {
                "noctalia msg status" => br#"{"locked": true}"#.to_vec(),
                "playerctl -l" => b"spotify\nmpv\n".to_vec(),
                _ => Vec::new(),
            };
            ran.push(line);
            Some(Ok(Output {
                status: ExitStatus::from_raw(0),
                stdout,
                stderr: Vec::new(),
            }))
        })
    }

    fn paused<T>(fut: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(fut)
    }

    fn remote() -> Remote {
        let cfg = Config {
            prefix: Some("t".into()),
            device_name: None,
            player: "spotify".into(),
            job_unit: String::new(),
            hwmon: String::new(),
            ha: HaConfig {
                url: String::new(),
                person: None,
            },
        };
        let mut remote = Remote::new(&cfg, mpsc::unbounded_channel().0);
        remote.dev = Devices {
            screen: Some("/nonexistent/backlight/panel".into()),
            kbd: Some("/nonexistent/leds/kbd_backlight".into()),
            battery: None,
            ac: None,
        };
        remote
    }

    fn ran(
        remote: &Remote,
        target: Option<&str>,
        cmd: Option<&str>,
        pct: Option<i64>,
    ) -> (bool, Vec<String>) {
        RAN.set(Some(Vec::new()));
        let ok = paused(remote.command(target, cmd, pct)).is_ok();
        let ran = RAN.take().unwrap_or_default();
        let ran = ran
            .into_iter()
            .filter(|c| c != "noctalia msg status")
            .collect();
        (ok, ran)
    }

    const UNLOCK: [&str; 2] = [
        "niri msg action power-on-monitors",
        "wtype -M ctrl a -m ctrl -k BackSpace -k Return",
    ];

    #[test]
    fn session_unlocks_only_on_unlock() {
        let mut remote = remote();
        let (tx, mut to_auth) = mpsc::unbounded_channel();
        remote.to_auth = tx;
        for cmd in [
            None,
            Some(""),
            Some("on"),
            Some("off"),
            Some("lokc"),
            Some("Unlock"),
        ] {
            remote.st().screen_off = true;
            assert_eq!(
                ran(&remote, Some("session"), cmd, None),
                (true, vec![]),
                "{cmd:?}"
            );
            assert!(remote.st().screen_off, "{cmd:?}");
            assert!(remote.st().unlocking_until.is_none(), "{cmd:?}");
            assert!(to_auth.try_recv().is_err(), "{cmd:?}");
        }
        assert_eq!(
            ran(&remote, Some("session"), Some("unlock"), None),
            (true, UNLOCK.map(String::from).to_vec())
        );
        assert!(!remote.st().screen_off);
        assert!(remote.st().unlocking_until.is_some());
        assert_eq!(
            to_auth.try_recv().ok(),
            Some(json!({"type": "hold", "s": UNLOCK_HOLD_S.as_secs()}))
        );
        remote.dev.kbd = None;
        assert_eq!(
            ran(&remote, Some("session"), Some("lock"), None),
            (true, vec!["niri msg action power-off-monitors".into()])
        );
        assert!(remote.st().screen_off);
    }

    #[test]
    fn unlock_waits_on_the_runtime_clock() {
        let remote = remote();
        RAN.set(Some(Vec::new()));
        let waited = paused(async {
            let start = tokio::time::Instant::now();
            remote.unlock().await.unwrap();
            start.elapsed()
        });
        RAN.take();
        assert_eq!(waited, Duration::from_millis(500));
    }

    #[test]
    fn unknown_target_runs_nothing() {
        let remote = remote();
        for target in [None, Some(""), Some("sesion"), Some("Session")] {
            for cmd in [None, Some("on"), Some("unlock"), Some("lock")] {
                assert_eq!(
                    ran(&remote, target, cmd, Some(50)),
                    (true, vec![]),
                    "{target:?} {cmd:?}"
                );
            }
        }
    }

    #[test]
    fn music_commands() {
        let remote = remote();
        let (ok, cmds) = ran(&remote, Some("music"), Some("level"), None);
        assert!(!ok);
        assert!(cmds.is_empty(), "{cmds:?}");
        assert_eq!(
            ran(&remote, Some("music"), Some("level"), Some(40)),
            (
                true,
                vec![
                    "playerctl -p spotify volume 0.40".into(),
                    "playerctl -p spotify play".into()
                ]
            )
        );
        assert_eq!(
            ran(&remote, Some("music"), Some("on"), Some(40)),
            (true, vec!["playerctl -p spotify play".into()])
        );
        assert_eq!(
            ran(&remote, Some("music"), Some("off"), None),
            (
                true,
                vec![
                    "playerctl -l".into(),
                    "playerctl -p spotify pause".into(),
                    "playerctl -p mpv pause".into()
                ]
            )
        );
    }

    #[test]
    fn screen_on_off() {
        let remote = remote();
        assert_eq!(
            ran(&remote, Some("screen"), Some("off"), None),
            (true, vec!["niri msg action power-off-monitors".into()])
        );
        assert!(remote.st().screen_off);
        remote.st().screen_level = 55;
        assert_eq!(
            ran(&remote, Some("screen"), Some("on"), None),
            (
                true,
                vec![
                    "niri msg action power-on-monitors".into(),
                    "brightnessctl -d panel set 55%".into()
                ]
            )
        );
        assert!(!remote.st().screen_off);
        assert_eq!(
            ran(&remote, Some("screen"), None, Some(150)),
            (
                true,
                vec![
                    "niri msg action power-on-monitors".into(),
                    "brightnessctl -d panel set 100%".into()
                ]
            )
        );
    }

    #[test]
    fn keyboard_levels() {
        let mut remote = remote();
        let set = |pct: &str| vec![format!("noctalia msg keyboard-backlight-set {pct}")];
        assert_eq!(
            ran(&remote, Some("keyboard"), Some("off"), None),
            (true, set("0"))
        );
        assert_eq!(
            ran(&remote, Some("keyboard"), Some("on"), None),
            (true, set("50"))
        );
        assert_eq!(
            ran(&remote, Some("keyboard"), None, Some(20)),
            (true, set("20"))
        );
        assert!(!remote.st().screen_off);
        remote.dev.kbd = None;
        assert_eq!(
            ran(&remote, Some("keyboard"), Some("on"), Some(20)),
            (true, vec![])
        );
    }

    #[test]
    fn on_restores_last_level_only_when_dark() {
        let dir = std::env::temp_dir().join(format!("ha-remote-test-{}", std::process::id()));
        let (screen, kbd) = (dir.join("panel"), dir.join("kbd_backlight"));
        let mut remote = remote();
        remote.dev.screen = Some(screen.clone());
        remote.dev.kbd = Some(kbd.clone());
        {
            let mut st = remote.st();
            st.screen_level = 40;
            st.kbd_level = 25;
        }
        let light = |brightness: &str| {
            for dev in [&screen, &kbd] {
                std::fs::create_dir_all(dev).unwrap();
                std::fs::write(dev.join("max_brightness"), "200").unwrap();
                std::fs::write(dev.join("brightness"), brightness).unwrap();
            }
        };
        let power_on = || String::from("niri msg action power-on-monitors");
        light("60");
        assert_eq!(
            ran(&remote, Some("screen"), Some("on"), None),
            (true, vec![power_on()])
        );
        assert_eq!(
            ran(&remote, Some("keyboard"), Some("on"), None),
            (true, vec![])
        );
        assert_eq!(
            ran(&remote, Some("screen"), Some("on"), Some(80)),
            (
                true,
                vec![power_on(), "brightnessctl -d panel set 80%".into()]
            )
        );
        light("0");
        assert_eq!(
            ran(&remote, Some("screen"), Some("on"), None),
            (
                true,
                vec![power_on(), "brightnessctl -d panel set 40%".into()]
            )
        );
        assert_eq!(
            ran(&remote, Some("keyboard"), Some("on"), None),
            (true, vec!["noctalia msg keyboard-backlight-set 25".into()])
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn power_off_needs_a_second_press() {
        let remote = remote();
        let press = || {
            RAN.set(Some(Vec::new()));
            let _ = paused(remote.power_off());
            RAN.take().unwrap_or_default()
        };
        assert_eq!(press(), Vec::<String>::new());
        assert_eq!(press(), ["systemctl poweroff"]);
        remote.st().armed_at = Instant::now().checked_sub(CONFIRM_WINDOW_S * 2);
        assert_eq!(press(), Vec::<String>::new());
        assert_eq!(press(), ["systemctl poweroff"]);
    }

    #[test]
    fn job_toggle_waits_after_start() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let remote = remote();
        let asks_ha = || {
            rt.block_on(remote.mirror_job(false))
                .is_err_and(|e| e.to_string() == "ha-remote-auth is not running")
        };
        assert!(asks_ha());
        remote.st().job_started = Some(Instant::now());
        assert!(!asks_ha());
        remote.st().job_started = Instant::now().checked_sub(Duration::from_secs(11));
        assert!(asks_ha());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn run_fails_on_nonzero_exit() {
        assert!(run(&["true"]).await.is_ok());
        let err = run(&["sh", "-c", "echo one >&2; echo lock refused >&2; exit 3"])
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("exit status: 3"), "{err}");
        assert!(err.ends_with("one | lock refused"), "{err}");
    }

    #[test]
    fn levels() {
        assert_eq!(level(&json!({"percentage": 42.5})), Ok(Some(42)));
        assert_eq!(level(&json!({"percentage": 0})), Ok(Some(1)));
        assert_eq!(
            level(&json!({"percentage": "None", "brightness": 255})),
            Ok(Some(100))
        );
        assert_eq!(level(&json!({"brightness": 128})), Ok(Some(50)));
        assert_eq!(
            level(&json!({"percentage": "", "brightness": null})),
            Ok(None)
        );
        assert!(level(&json!({"percentage": "x"})).is_err());
        assert!(level(&json!({"brightness": "128"})).is_err());
        assert!(level(&json!({"percentage": true})).is_err());
    }

    #[test]
    fn smc_entities() {
        let (id, state, attrs) = smc_entity("mba", "MBA", "Fan 1", 2000).unwrap();
        assert_eq!((id.as_str(), state), ("sensor.mba_fan_1", json!(2000)));
        assert_eq!(attrs["friendly_name"], "MBA fan 1");
        let (id, state, _) = smc_entity("mba", "MBA", "CPU/GPU Temperature", 45850).unwrap();
        assert_eq!(
            (id.as_str(), state),
            ("sensor.mba_cpu_gpu_temp", json!(45.9))
        );
        let (id, state, _) = smc_entity("mba", "MBA", "Hotspot Temp", 45750).unwrap();
        assert_eq!(
            (id.as_str(), state),
            ("sensor.mba_hotspot_temp", json!(45.8))
        );
        assert!(smc_entity("mba", "MBA", "Total System Power", 1).is_none());
    }

    #[test]
    fn nuphy_frames() {
        let mut f = frame(0x0f, 0xd6, &[1, 1, 0, 1, 50]);
        checksum(&mut f);
        assert_eq!(
            &f[..9],
            &[0x55, 0xd6, 0, 0x76, 0x0e, 0x0e, 0x0f, 0x0e, 50 ^ 0x0f]
        );
        assert!(f[9..].iter().all(|b| *b == 0));
    }
}
