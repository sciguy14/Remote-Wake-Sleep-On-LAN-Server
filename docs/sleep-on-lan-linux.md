Putting a Linux computer to sleep with RWSOLS
=============================================

The sleep button works with Linux once the computer runs a small listener that answers the same request as the Windows utility. This guide uses [Sleep-On-LAN (`sol`)](https://github.com/SR-G/sleep-on-lan) by SR-G, version 1.1.1 (Apache 2.0 license). Nothing changes on the Pi.

When you press **Sleep!**, the Pi requests `http://<computer's IP>:7760/suspend`. The port and command are shared by every computer in RWSOLS, so the settings below match the Windows defaults and both kinds of computer can be on one list. If you changed `$COMPUTER_SLEEP_CMD_PORT` or `$COMPUTER_SLEEP_CMD` in `config.php`, use your values instead of `7760` and `suspend`.

Do all of this on the Linux computer, not the Pi. It needs systemd and an x86-64 or ARM processor. In every step, replace `192.0.2.10` with your Pi's LAN address and `192.0.2.20` with the Linux computer's. Both addresses should be reserved in your router so that they don't change.


1. Check that it can sleep and wake
-----------------------------------
Turn on Wake-on-LAN first, or the computer won't wake up again remotely.

1. Enable Wake-on-LAN in the BIOS/UEFI. The name of the setting varies.
2. Find the wired network interface with `ip link` (for example `enp1s0`), then check that it supports waking. `Supports Wake-on` must include `g`:

       sudo ethtool enp1s0 | grep Wake-on

3. Turn it on permanently. With NetworkManager, find the connection's name with `nmcli connection show`, then:

       sudo nmcli connection modify "Wired connection 1" 802-3-ethernet.wake-on-lan magic
       sudo nmcli connection up "Wired connection 1"

   Without NetworkManager, use your distribution's network settings, or the `WakeOnLan=magic` option of a systemd `.link` file.
4. Run the `ethtool` command again. It should now say `Wake-on: g`.
5. While you are at the computer, run `sudo systemctl suspend`, then wake it from RWSOLS. Fix any problem here before you continue.


2. Install the listener
-----------------------
On an ARM computer, use `linux_arm64` (64-bit) or `linux_arm` (32-bit) instead of `linux_amd64`.

    cd "$(mktemp -d)"
    curl -fLO https://github.com/SR-G/sleep-on-lan/releases/download/1.1.1-RELEASE/SleepOnLAN-1.1.1-RELEASE.zip
    echo "6a3c5ec48a85663233ea641c4b1a90283b2fe9b46487c31c3b9338de75e2b6da  SleepOnLAN-1.1.1-RELEASE.zip" | sha256sum -c
    unzip -j SleepOnLAN-1.1.1-RELEASE.zip linux_amd64/sol
    sudo install -m 755 sol /usr/local/bin/sol
    sudo useradd --system --no-create-home --shell /usr/sbin/nologin sleeponlan

Stop if the checksum line does not say `OK`. The project does not publish checksums; this one was taken from the release file when this guide was written, so it only shows that the file has not changed since then.


3. Configure it
---------------
Create `/etc/sol.json`:

```json
{
  "Listeners": ["HTTP:7760"],
  "ExitIfAnyPortIsAlreadyUsed": true,
  "Commands": [
    {
      "Operation": "suspend",
      "Command": "/usr/bin/systemctl suspend",
      "Default": true
    }
  ]
}
```

Create `/etc/polkit-1/rules.d/50-sleep-on-lan.rules`. It lets the `sleeponlan` user suspend the computer, and gives it no other rights:

```js
polkit.addRule(function(action, subject) {
    if (subject.user == "sleeponlan" &&
        (action.id == "org.freedesktop.login1.suspend" ||
         action.id == "org.freedesktop.login1.suspend-multiple-sessions")) {
        return polkit.Result.YES;
    }
});
```

Create `/etc/systemd/system/sleep-on-lan.service`, with your Pi's address in the second `IPAddressAllow` line:

```ini
[Unit]
Description=Sleep-On-LAN listener for RWSOLS
After=network.target

[Service]
User=sleeponlan
Group=sleeponlan
ExecStart=/usr/local/bin/sol --config /etc/sol.json
Restart=always
RestartSec=5

# Only this computer and the Pi may connect
IPAddressDeny=any
IPAddressAllow=localhost
IPAddressAllow=192.0.2.10

# Least privilege
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
```

The polkit rule needs polkit 0.106 or later (check with `pkaction --version`). Debian 12, Ubuntu 24.04 and later have it. Ubuntu 22.04 has 0.105, which ignores this file. There, skip the rule and delete the `User=` and `Group=` lines, which makes the listener run as root.


4. Allow only the Pi through the firewall
-----------------------------------------
The request is plain HTTP with no password, so anyone who can reach the port can put the computer to sleep. RWSOLS can't send a password, so don't set the listener's `Auth` option. Never forward this port on your router.

The `IPAddress` lines in the service already block everyone but the Pi. Some kernels don't support them and ignore them, so use a firewall as well.

With ufw, if it is already on (`sudo ufw status`):

    sudo ufw allow from 192.0.2.10 to any port 7760 proto tcp

With firewalld:

    sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.0.2.10" port port="7760" protocol="tcp" accept'
    sudo firewall-cmd --reload

If ufw is off and you want to turn it on, allow SSH and anything else you use first, or you can lock yourself out. The computer must also keep answering pings from the Pi, because that is how RWSOLS tells whether it is awake. Both firewalls allow pings by default.


5. Start it and test it
-----------------------
1. Start the listener, now and at every boot:

       sudo systemctl daemon-reload
       sudo systemctl enable --now sleep-on-lan

2. On the Linux computer, check that it is running. This does not put it to sleep:

       systemctl status sleep-on-lan
       curl http://localhost:7760/state/local

3. On the Pi, the same check should answer:

       curl -m 5 http://192.0.2.20:7760/state/local

4. On any other computer, that command should fail. If it answers, fix the firewall.
5. Save your work, then press **Sleep!** in RWSOLS. The page should report that the computer is asleep. Wake it from RWSOLS, then put it to sleep once more to check that the listener survived.


If it doesn't work
------------------
- **See what happened:** `journalctl -u sleep-on-lan -n 50`. The page says "Command Succeeded!" for any answer from the computer, even an error, so the log is the better guide.
- **"Can't execute command" in the log:** suspending was refused. Check the polkit rule and its version, and run `systemd-inhibit --list` to see whether another program is blocking sleep.
- **It sleeps but never wakes:** repeat step 1. Some computers turn Wake-on-LAN off again after a resume, so check `ethtool` after waking too.
- **Remove it:**

      sudo systemctl disable --now sleep-on-lan
      sudo rm /etc/systemd/system/sleep-on-lan.service /etc/polkit-1/rules.d/50-sleep-on-lan.rules /etc/sol.json /usr/local/bin/sol
      sudo systemctl daemon-reload
      sudo userdel sleeponlan

  Remove the firewall rule as well.
