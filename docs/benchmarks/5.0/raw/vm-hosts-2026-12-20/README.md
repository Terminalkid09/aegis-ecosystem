# Clean-host VMs (Linux + Windows) — 2026-12-20

Environment: Windows 11 host (32 GB RAM, 16 logical CPUs), WSL Ubuntu 24.04
root with `/dev/kvm` (nested KVM) and QEMU 8.2.2. WSL memory 11 GiB; no host
firewall/route changes.

## Linux VM

- Source image: `noble-server-cloudimg-amd64.img` (Ubuntu 24.04.5 LTS cloud
  image) from `https://cloud-images.ubuntu.com/noble/current/`, 607,831,552
  bytes, SHA-256
  `8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757`.
- VM: `aegis-clean-ubuntu`, QEMU/KVM `-cpu host -m 2048 -smp 2`, 20 GiB
  qcow2 overlay, cloud-init seed (`aegis` sudo, SSH key only, no password),
  user-mode networking with `127.0.0.1:2222 -> 22`.
- Boot proof: `ubuntu-clean-vm.txt` (`Ubuntu 24.04.5 LTS`,
  `6.8.0-155-generic`, `systemd-detect-virt = kvm`, cloud-init finished,
  marker `/etc/aegis-clean-host = clean-ubuntu-ready`).
- Clean-host package test: `ubuntu-deb-install-uninstall.log`. Server packages
  4.3.0 (the current `dist/` artifacts; 5.0.0 `.deb` not built here) were GPG
  verified with `aegis-pilot-signing-key.asc`, installed after `docker.io`
  dependency from Ubuntu repos, `ak version` returned `4.3.0`, then
  `aegis-suite kraken aegis aegis-agent` were removed (`CLEAN_UBUNTU_PACKAGE_TEST_OK`).
  Note: `aegis-agent_4.3.0_amd64.deb` is signed with an ephemeral test GPG key
  (mode `test`), not the pilot key; server packages are `self-signed` pilot.
  `ubuntu-deb-gpg-fail.log` is kept as the raw first attempt where I verified
  the agent `.asc` with the pilot key only (expected failure, no public key).
  This is a 4.3.0 package test on a clean VM, not a 5.0 package build proof.

## Windows VM

- ISO: Windows Server 2022 Evaluation (64-bit, en-US), official link
  `https://go.microsoft.com/fwlink/p/?LinkID=2195280&clcid=0x409&culture=en-us&country=US`
  -> `SERVER_EVAL_x64FRE_en-us.iso`, 5,044,094,976 bytes, SHA-256
  `3e4fa6d8507b554856fc9ca6079cc402df11a8b79344871669f0251535255325` (90-day
  evaluation licence; no product key).
- VM: `aegis-clean-win`, QEMU/KVM `-cpu host -m 3072 -smp 2`, 40 GiB qcow2,
  e1000 NIC, user-mode networking with `127.0.0.1:2223 -> 22`.
- Unattended install: `Autounattend.xml` ISO selects Windows Server 2022
  Standard Evaluation (Desktop Experience), sets Administrator password,
  auto-logon and FirstLogonCommand to enable OpenSSH Server. The desktop
  screenshot `windows-server-2022-desktop.png` proves first logon; the
  `/etc`-style marker file was not found, so `windows-clean-vm.txt` records the
  SSH hostname (`aegis-clean-win`), user (`administrator`) and OS caption
  (`Microsoft Windows Server 2022 Standard Evaluation`, 10.0.20348).
- Clean-host MSI test (`windows-msi-install-uninstall.log`): copied
  `dist/aegis-agent-5.0.0-x64.msi` (SHA-256
  `7ad95bc2baff2fa96cb44eef56748e07d9a02270e16c2bef842f1336f68791be`, equal to
  its sidecar) to the VM; imported `aegis-test-signing.cer` with `certutil`
  into `Root` and `TrustedPublisher`; `Get-AuthenticodeSignature` returned
  `Valid` (`CN=Aegis Test Signing`); `msiexec /i ... /qn BRAIN_URL=...` exited
  0, `C:\Program Files\Aegis\aegis-agent.exe` present, service `AegisAgent`
  created (Stopped, Automatic), `aegis-agent.exe -version` returned `5.0.0`;
  `msiexec /x` exited 0, exe removed, service removed
  (`CLEAN_WINDOWS_MSI_TEST_OK`). This is the existing test-signed 5.0 agent
  MSI, not a build from the new `-SelfSigned` server-MSI branch; the test
  certificate expires 2026-12-21 and has no timestamp, so it is not a
  production signature.
- CAPEv2: not installed or verified on this VM; the Windows VM is a clean host
  for package tests, not a CAPEv2 guest. CAPEv2 remains open work.
