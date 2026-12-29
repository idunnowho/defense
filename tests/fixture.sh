#!/bin/sh
# Builds a simulated, compromised Parrot OS filesystem in the given directory.
# Nothing here is malicious: it is only text files and dangling links.
set -eu
R=$1
mkdir -p "$R"/proc/net "$R"/proc/sys/kernel/yama "$R"/proc/sys/net/ipv4/conf/all "$R"/proc/sys/net/ipv4/conf/default \
  "$R"/etc/ssh "$R"/etc/ufw "$R"/etc/sudoers.d "$R"/etc/systemd/system/multi-user.target.wants "$R"/home/sam/.ssh \
  "$R"/sys/class/net/eth0 "$R"/sys/module/apparmor/parameters "$R"/sys/bus/usb/devices "$R"/var/lib/apt/lists "$R"/usr/bin
cd "$R"
proc() { # pid ppid name cmdline exe
  mkdir -p proc/$1/fd
  printf 'Name:\t%s\nPPid:\t%s\nUid:\t1000\t1000\t1000\t1000\n' "$3" "$2" > proc/$1/status
  printf '%s' "$4" | tr ' ' '\0' > proc/$1/cmdline
  [ -z "$5" ] || ln -s "$5" proc/$1/exe
}
sock() { ln -s "socket:[$3]" proc/$1/fd/$2; }
proc 1 0 systemd "/sbin/init" /usr/lib/systemd/systemd
proc 2 0 kthreadd "" ""
proc 40 2 kworker/0:1 "" ""
proc 700 1 sshd "sshd: /usr/sbin/sshd -D" /usr/sbin/sshd;           sock 700 3 100
proc 710 1 mariadbd "/usr/sbin/mariadbd" /usr/sbin/mariadbd;         sock 710 9 101
proc 720 1 cupsd "/usr/sbin/cupsd -l" /usr/sbin/cupsd;               sock 720 7 102
proc 900 1 firefox-esr "firefox-esr" /usr/lib/firefox-esr/firefox-esr; sock 900 50 103
proc 950 900 bash "bash" /usr/bin/bash
proc 1337 1 bash "bash -i" /usr/bin/bash;                            sock 1337 0 104; sock 1337 1 104
proc 1400 1 kworker/u8:3 "[kworker/u8:3]" /usr/lib/.cache/kw
proc 1500 1 updater "/dev/shm/updater" "/dev/shm/updater (deleted)"
H='  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
t() { echo "   $1: $2 $3 $4 00000000:00000000 00:00000000 00000000  1000        0 $5 1"; }
{ echo "$H"
  t 0 00000000:0016 00000000:0000 0A 100
  t 1 00000000:0CEA 00000000:0000 0A 101
  t 2 0100007F:0277 00000000:0000 0A 102
  t 3 3201A8C0:C822 22D8B85D:01BB 01 103
  t 4 3201A8C0:9C40 2A7100CB:115C 01 104
} > proc/net/tcp
cat > proc/net/arp <<X
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         de:ad:be:ef:00:01     *        eth0
192.168.1.66     0x1         0x2         de:ad:be:ef:00:01     *        eth0
X
printf 'Iface\tDestination\tGateway\tFlags\neth0\t00000000\t0101A8C0\t0003\n' > proc/net/route
printf 'Tcp: InErrs OutRsts\nTcp: 0 10\n' > proc/net/snmp
echo 0x1003 > sys/class/net/eth0/flags
echo Y > sys/module/apparmor/parameters/enabled
for kv in kernel/randomize_va_space=2 kernel/kptr_restrict=0 kernel/dmesg_restrict=0 kernel/yama/ptrace_scope=0 \
  kernel/unprivileged_bpf_disabled=2 net/ipv4/tcp_syncookies=1 net/ipv4/conf/all/rp_filter=0 net/ipv4/conf/default/rp_filter=2 \
  net/ipv4/conf/all/accept_redirects=0 net/ipv4/conf/default/accept_redirects=0 net/ipv4/conf/all/accept_source_route=0
do echo "${kv#*=}" > "proc/sys/${kv%=*}"; done
printf 'root:x:0:0:root:/root:/bin/bash\nsam:x:1000:1000::/home/sam:/bin/bash\ntoor:x:0:0::/:/bin/sh\n' > etc/passwd
printf 'root:*:19000:0:99999:7:::\nsam::19000:0:99999:7:::\n' > etc/shadow
chmod 640 etc/shadow
echo 'ENABLED=no' > etc/ufw/ufw.conf
echo 'PermitRootLogin yes' > etc/ssh/sshd_config
ln -s /lib/systemd/system/ssh.service etc/systemd/system/multi-user.target.wants/ssh.service
echo 'ssh-ed25519 AAAA sam' > home/sam/.ssh/authorized_keys
touch usr/bin/parrot-upgrade
now=$(date +%s); i=0
j() { printf '{"__REALTIME_TIMESTAMP":"%s%06d","SYSLOG_IDENTIFIER":"%s","_UID":"%s","_TRANSPORT":"%s","MESSAGE":"%s"}\n' "$((now-60+i))" "$i" "$1" "$2" "$3" "$4"; i=$((i+1)); }
{
  for p in 1 2 3 4 5 6 7 8 9 10 11 12; do j sshd-session 0 syslog "Failed password for invalid user admin from 203.0.113.77 port 40$p ssh2"; done
  for p in 21 22 23 25 80 110 139 443 445 3306 5432; do j kernel 0 kernel "[UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.23 DST=192.168.1.50 LEN=44 PROTO=TCP SPT=51000 DPT=$p WINDOW=1024 RES=0x00 SYN URGP=0"; done
  j sudo 1000 syslog "pam_unix(sudo:auth): authentication failure; logname=sam uid=1000 euid=0 tty=/dev/pts/1 ruser=sam rhost=  user=sam"
} > journal.jsonl
