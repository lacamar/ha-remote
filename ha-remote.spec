%global tag 0.4.29

Name:     ha-remote
Version:  %{tag}
Release:  1%{?dist}
Summary:  Control a niri laptop from Home Assistant and Apple Home

License:  AGPL-3.0-only
URL:      https://github.com/lacamar/ha-remote
Source0:  %{url}/archive/v%{version}/%{name}-%{version}.tar.gz

BuildRequires: cargo-rpm-macros >= 26
BuildRequires: systemd-rpm-macros
%{?systemd_ordering}

Requires: wtype
Requires: brightnessctl
Requires: playerctl
Requires: niri
Requires: /usr/bin/noctalia
Requires: pam

%description
Agent that connects to Home Assistant over WebSocket and exposes the laptop as
switches, lights, a fan and sensors, with phone approval for sudo, polkit and
the lock screen.

%prep
%autosetup
%cargo_prep
rm -f Cargo.lock

%generate_buildrequires
%cargo_generate_buildrequires

%build
%cargo_build

%install
install -Dm755 target/rpm/ha-remote target/rpm/ha-remote-setup target/rpm/ha-remote-auth -t %{buildroot}%{_bindir}
install -Dm755 target/rpm/pam-helper -t %{buildroot}%{_libexecdir}/%{name}
install -Dm644 ha-remote.service -t %{buildroot}%{_userunitdir}
install -Dm644 70-ha-remote-nuphy.rules -t %{buildroot}%{_udevrulesdir}
install -Dm644 ha-remote-auth.service -t %{buildroot}%{_unitdir}
install -Dm644 config.example.toml auth.example.toml -t %{buildroot}%{_datadir}/%{name}
install -dm700 %{buildroot}%{_sysconfdir}/%{name}

%check
%cargo_test

%post
%systemd_user_post %{name}.service
%systemd_post %{name}-auth.service
if [ $1 -gt 1 ] && grep -qs %{_libexecdir}/%{name}/pam-helper %{_sysconfdir}/pam.d/*; then
    %{_bindir}/ha-remote-auth enable >/dev/null || :
fi

%preun
%systemd_user_preun %{name}.service
%systemd_preun %{name}-auth.service
if [ $1 -eq 0 ]; then
    %{_bindir}/ha-remote-auth disable || :
fi

%postun
%systemd_user_postun_with_restart %{name}.service
%systemd_postun_with_restart %{name}-auth.service

%files
%license LICENSE
%doc README.md
%{_bindir}/ha-remote
%{_bindir}/ha-remote-setup
%{_bindir}/ha-remote-auth
%{_libexecdir}/%{name}/
%{_userunitdir}/ha-remote.service
%{_udevrulesdir}/70-ha-remote-nuphy.rules
%{_unitdir}/ha-remote-auth.service
%dir %attr(0700,root,root) %{_sysconfdir}/%{name}
%{_datadir}/%{name}

%changelog
* Sat Dec 26 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.29-1
- Update proc-macro2 1.0.107 -> 1.0.109 in Cargo.lock
- no other crate changed

* Fri Dec 25 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.28-1
- Update cc 1.15.0 -> 1.16.0 in Cargo.lock
- no other crate changed

* Fri Dec 25 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.27-1
- License AGPL-3.0-only

* Wed Dec 23 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.26-1
- Updated rustix 1.1.6 -> 1.1.7 and tokio 1.54.2 -> 1.55.0 in Cargo.lock
- tokio adds windows-link 0.101.0 (Windows-only). just lint and just test pass (60 tests)

* Tue Dec 22 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.25-1
- Updated exactly the six listed crates in Cargo.lock (block-buffer 0.12.3, cc 1.15.0, libc 0.2.192, o
- just lint and just test pass

* Sun Dec 20 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.24-1
- Cargo.lock updated to exactly the nine listed versions
- out-of-scope updates reverted and cc pinned to 1.14.0. The syn 2 removal and the dropped once_cell e

* Mon Dec 14 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.23-1
- ha-remote actions are now async fns that await run_timeout and tokio sleep. The spawn_blocking, bloc

* Fri Dec 11 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.22-1
- Rawhide COPR chroot failed because Fedora rawhide ships tokio-tungstenite 0.30.0 and Cargo.toml allo
- widened the range to >=0.29, <0.31 and locked 0.30.0. COPR rebuild not run

* Fri Dec 11 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.21-1
- cargo update: hyper-util 0.1.22, schannel 0.1.31, serde/serde_core/serde_derive 1.0.230
- lint and tests pass

* Tue Dec 08 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.20-1
- Updated getrandom 0.4.4, hyper 1.13.1, r-efi 7.2.0, serde_json 1.0.157 in Cargo.lock
- lint and tests pass

* Mon Dec 07 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.19-1
- Fingerprint stays armed until the prompt closes
- Idle touch timeouts spend no round

* Mon Dec 07 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.18-1
- Stress test runs in batches of 50

* Mon Dec 07 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.17-1
- Stress tests use live child pids

* Mon Dec 07 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.16-1
- Busy or asleep immurok no longer ends fingerprint
- Randomized fingerprint stress tests

* Mon Dec 07 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.15-1
- Re-arm fingerprint after mismatches
- Retry fingerprint when daemon busy

* Sun Dec 06 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.14-1
- Fix retire_shared_tag test in containers

* Sun Dec 06 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.13-1
- Share one phone notification tag across requests
- Replace finished request with silent note, then clear

* Sun Dec 06 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.12-1
- Retry failed phone notification clears on reconnect

* Sun Dec 06 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.11-1
- Update cc, find-msvc-tools, memchr, serde_json, signal-hook-registry, sync_wrapper in Cargo.lock

* Sat Dec 05 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.10-1
- immurok fingerprint alongside phone and password
- Prompt names the sensor

* Sat Dec 05 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.9-1
- Bumped http 1.6.0, ipnet 2.12.3, pin-project-lite 0.2.19 in Cargo.lock

* Fri Dec 04 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.8-1
- Cause: HA tailnet peer offline since 2026-12-03, so each connect fails after 7.2s with ETIMEDOUT and
- live drops come from hotspot relay changes and suspend/resume. Fix: ping HA on each approval request

* Mon Nov 30 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.7-1
- Ws::auth returns ha_version (or "unknown")
- ha-remote-auth logs 'connected to Home Assistant {version}' once per connection and shows it in chec
- new lib test covers both cases
- fake_ha sends ha_version. Setup fake server not changed: it tests auth_invalid rejection

* Sat Nov 28 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.6-1
- Lowercase configured entity prefix
- Unlock session only on explicit unlock
- Drop Python-parity shims
- Spec tag is the only version

* Sat Nov 28 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.5-1
- Bumped Cargo.toml/Cargo.lock to spec tag 0.4.4, added test asserting CARGO_PKG_VERSION equals spec %

* Sat Nov 28 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.4-1
- run() errors on non-zero exit (stderr tail)
- lock() re-checks noctalia locked before power-off
- failed suspend/poweroff restores last_seen
- test added

* Fri Nov 27 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.3-1
- cargo update bumped the 21 listed crates in Cargo.lock
- just lint and just test pass
- committed 0d41958

* Fri Nov 27 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.2-1
- ha-remote-setup Setup::ws now uses Ws::auth so a rejected token fails with 'HA rejected the token'
- added fake-websocket test

* Wed Nov 11 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.1-1
- Verify pkexec binary and asker uid
- Reject approve from Deny event
- Reject unknown auth.toml keys
- Fix PAM line glued onto unterminated last line
- Keep listening after accept and submit errors
- Bound socket lines, sanitize command text
- Don't log config lines on parse errors
- Re-check lock before typing unlock
- HTTP timeout and backoff reset in user daemon
- Document approval limits

* Mon Nov 09 2026 Lachlan Marie <lchlnm@pm.me> - 0.4.0-1
- Rewrite in Rust
- Drop Python and pywayland dependencies

* Thu Oct 29 2026 Lachlan Marie <lchlnm@pm.me> - 0.3.4-1
- Focus polkit panel monitor before submitting
- Fix dev-deploy finding local haremote.py

* Tue Oct 27 2026 Lachlan Marie <lchlnm@pm.me> - 0.3.3-1
- Stop logging HA token on poll errors
- Dedupe repeated HTTP poll errors

* Mon Oct 19 2026 Lachlan Marie <lchlnm@pm.me> - 0.3.2-1
- Log tailscale state on disconnect
- Run tests in %%check

* Fri Oct 09 2026 Lachlan Marie <lchlnm@pm.me> - 0.3.1-1
- Never type into a focused window for polkit
- Document floating polkit panel

* Fri Oct 09 2026 Lachlan Marie <lchlnm@pm.me> - 0.3.0-1
- Fix tap approval after reconnect
- Clear stale notifications on restart
- Rate limit prompts
- Add ha-remote-auth check
- Add per-kind policy
- Log verdicts to the HA logbook
- Allow ssh from listed networks
- Add watchdog and sandboxing

* Fri Oct 09 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.17-1
- Dismiss the prompt on deny
- Deny by cancelling the tap confirmation

* Fri Oct 09 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.16-1
- Approve by tapping the notification
- Show the command in the tap confirmation

* Fri Oct 09 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.15-1
- Send approvals as time-sensitive
- Re-send approval when tapped

* Thu Oct 08 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.14-1
- Fix lock screen re-asking after approval

* Wed Oct 07 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.13-1
- Approve polkit text prompts
- Show the polkit caller's command

* Wed Oct 07 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.12-1
- Approve sudo on a VT console

* Sun Oct 04 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.11-1
- Approve polkit while locked
- Never type into the lock screen
- List all pending pkexec commands

* Sat Oct 03 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.10-1
- Setup pairs the HomeKit lock
- NuPhy: skip the dongle

* Sat Oct 03 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.9-1
- README: pairing the HomeKit lock

* Sat Oct 03 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.8-1
- HomeKit lock replaces Lock/Unlock toggles
- Drop Pause music, music off covers it

* Fri Oct 02 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.7-1
- Pause every MPRIS player, music off included
- Momentary controls back to input_boolean, reset at once

* Fri Oct 02 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.6-1
- Pause music button
- README: NuPhy sync is wired only
- Lock screen input asks the phone

* Fri Oct 02 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.5-1
- Mirror keyboard backlight to NuPhy keyboards
- udev access to NuPhy vendor HID interface
- Keyboard backlight via noctalia/UPower

* Fri Oct 02 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.4-1
- Drop homekit_only option
- Drop 0.1 helper migration from setup
- Drop from-checkout protocol path
- Simplify job toggle and setup

* Wed Sep 30 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.3-1
- No info line in the polkit panel

* Wed Sep 30 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.2-1
- Phone approval alongside the open password prompt
- Empty lock screen submit asks the phone
- Refresh PAM lines on upgrade

* Wed Sep 30 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.1-1
- Phone first for sudo and polkit, input cancels

* Wed Sep 30 2026 Lachlan Marie <lchlnm@pm.me> - 0.2.0-1
- Phone approval via PAM instead of typing the password
- Root ha-remote-auth service
- Momentary controls as input_button
- Unlock button
- Drop dashboard approve/deny and request sensor
- Fix hosts without battery or AC

* Wed Sep 30 2026 Lachlan Marie <lchlnm@pm.me> - 0.1.3-2
- Restart user service on upgrade
- Add systemd ordering

* Wed Sep 30 2026 Lachlan Marie <lchlnm@pm.me> - 0.1.3-1
- Clear password field before typing
- Desk plug automation keyed on presence
- Drop arrive reminder and desk plug automations from setup

* Tue Sep 22 2026 Lachlan Marie <lchlnm@pm.me> - 0.1.2-1
- Tidier notification text

* Tue Sep 22 2026 Lachlan Marie <lchlnm@pm.me> - 0.1.1-1
- Ignore lingering polkit panel after typing

* Tue Sep 22 2026 Lachlan Marie <lchlnm@pm.me> - 0.1.0-1
- Initial package
