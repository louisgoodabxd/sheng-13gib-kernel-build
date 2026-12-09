#!/usr/bin/env bash
set -euo pipefail
umask 022

shadow_hashes=${SHENG_SHADOW_HASHES:?Two local SHA-512 crypt hashes are required}
unset SHENG_SHADOW_HASHES
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates curl debian-archive-keyring debootstrap e2fsprogs gzip kmod

release=7.3.4
abi=7.3.4-sm8550-00104-g87ac0f2347eb
firmware_commit=053da477a5c338ac28d7c1c869e8c3ff7ca24d11
output=$PWD/debian-rootfs-output
mkdir "$output"
work=$(mktemp -d)
root=$work/root
pkg=$work/kernel
image=$work/sheng-debian-trixie-arm64.img
mkdir "$root" "$pkg"
cleanup() {
    if mountpoint -q "$root"; then
        umount -R "$root"
    fi
}
trap cleanup EXIT

curl --fail --location --retry 4 --silent --show-error \
    "https://github.com/ianchb/sm8550-mainline/releases/download/$release/linux-xiaomi-sheng.deb" \
    -o "$work/linux-xiaomi-sheng.deb"
printf '%s  %s\n' 9b396931f9a00486ebcf34b5f3e4d52e64bcf1c95a60e987fd92ecbb52cd3040 \
    "$work/linux-xiaomi-sheng.deb" | sha256sum -c -
dpkg-deb -x "$work/linux-xiaomi-sheng.deb" "$pkg"
curl --fail --location --retry 4 --silent --show-error \
    "https://codeload.github.com/ianchb/sheng-firmware/tar.gz/$firmware_commit" \
    -o "$work/firmware.tar.gz"

truncate -s 8G "$image"
mkfs.ext4 -F -L debian -m 0 -O '^orphan_file,^metadata_csum_seed' \
    -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 "$image"
mount -o loop "$image" "$root"
debootstrap --arch=arm64 --variant=minbase --components=main,non-free-firmware \
    trixie "$root" https://deb.debian.org/debian > "$work/debootstrap.log" 2>&1 || {
    tail -n 100 "$work/debootstrap.log"
    test ! -f "$root/debootstrap/debootstrap.log" || tail -n 60 "$root/debootstrap/debootstrap.log"
    exit 1
}
mount --rbind /dev "$root/dev"
mount --make-rslave "$root/dev"
mount -t proc proc "$root/proc"
mount -t sysfs sysfs "$root/sys"
cp -L /etc/resolv.conf "$root/etc/resolv.conf"
cat > "$root/usr/sbin/policy-rc.d" <<'EOF'
#!/bin/sh
exit 101
EOF
chmod 0755 "$root/usr/sbin/policy-rc.d"
cat > "$root/etc/apt/sources.list" <<'EOF'
deb https://deb.debian.org/debian trixie main non-free-firmware
deb https://deb.debian.org/debian trixie-updates main non-free-firmware
deb https://security.debian.org/debian-security trixie-security main non-free-firmware
EOF
# Bootstrap the certificate bundle before enabling HTTPS inside minbase.
sed -i 's|https://|http://|g' "$root/etc/apt/sources.list"
chroot "$root" apt-get update -qq
chroot "$root" apt-get install -y --no-install-recommends ca-certificates
sed -i 's|http://|https://|g' "$root/etc/apt/sources.list"
chroot "$root" apt-get update -qq
chroot "$root" apt-get install -y --no-install-recommends \
    systemd-sysv systemd-resolved systemd-timesyncd udev dbus-user-session \
    e2fsprogs kmod iproute2 iputils-ping openssh-server sudo rfkill \
    firmware-realtek wireless-regdb usbutils \
    lightdm lightdm-gtk-greeter xserver-xorg-core xserver-xorg-input-libinput \
    libgl1-mesa-dri xfce4-session xfwm4 xfce4-panel xfdesktop4 xfce4-settings \
    thunar xfce4-terminal onboard fonts-dejavu adwaita-icon-theme

install -d "$root/usr/lib/modules" "$root/usr/lib/firmware"
# The release has used both /lib and /usr/lib layouts. Debian is usrmerged.
for prefix in "$pkg/lib" "$pkg/usr/lib"; do
    if [ -d "$prefix/modules/$abi" ]; then
        cp -a --no-preserve=ownership "$prefix/modules/$abi" "$root/usr/lib/modules/"
    fi
    if [ -d "$prefix/firmware" ]; then
        cp -a --no-preserve=ownership "$prefix/firmware/." "$root/usr/lib/firmware/"
    fi
done
tar --extract --gzip --file="$work/firmware.tar.gz" --strip-components=1 \
    --no-same-owner --directory="$root/usr/lib/firmware"
rm -f "$root/usr/lib/modules/$abi/build" "$root/usr/lib/modules/$abi/source"
chroot "$root" depmod "$abi"

printf '%s\n' 'PARTLABEL=debian / ext4 defaults,x-systemd.growfs 0 1' > "$root/etc/fstab"
printf '%s\n' sheng > "$root/etc/hostname"
printf '%s\n' '127.0.0.1 localhost' '127.0.1.1 sheng' '::1 localhost ip6-localhost ip6-loopback' > "$root/etc/hosts"
install -d "$root/etc/cloud" "$root/etc/systemd/network" \
    "$root/etc/systemd/resolved.conf.d" "$root/etc/ssh/sshd_config.d" \
    "$root/etc/systemd/system/ssh.service.d" "$root/etc/systemd/system/getty@tty1.service.d" \
    "$root/etc/systemd/system/lightdm.service.d" "$root/etc/lightdm/lightdm.conf.d" \
    "$root/etc/xdg/autostart" "$root/usr/local/libexec"
touch "$root/etc/cloud/cloud-init.disabled"
cat > "$root/etc/systemd/network/20-wired.network" <<'EOF'
[Match]
Name=en* eth* usb*
Type=ether

[Link]
RequiredForOnline=no

[Network]
DHCP=yes
LinkLocalAddressing=yes
MulticastDNS=yes
EOF
cat > "$root/etc/systemd/resolved.conf.d/20-sheng.conf" <<'EOF'
[Resolve]
MulticastDNS=yes
EOF
ln -sfn /run/systemd/resolve/stub-resolv.conf "$root/etc/resolv.conf"
cat > "$root/etc/ssh/sshd_config.d/20-sheng.conf" <<'EOF'
PermitRootLogin no
PasswordAuthentication yes
AllowUsers sheng
EOF
cat > "$root/etc/systemd/system/sheng-ssh-host-keys.service" <<'EOF'
[Unit]
Description=Generate local SSH host keys
Before=ssh.service

[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A
RemainAfterExit=yes
EOF
cat > "$root/etc/systemd/system/ssh.service.d/10-host-keys.conf" <<'EOF'
[Unit]
Requires=sheng-ssh-host-keys.service
After=sheng-ssh-host-keys.service
EOF
chroot "$root" useradd --create-home --groups sudo --shell /bin/bash sheng
printf '%s\n' "$shadow_hashes" | tr -d '\r' | chroot "$root" chpasswd -e
unset shadow_hashes
cat > "$root/etc/systemd/system/getty@tty1.service.d/20-sheng.conf" <<'EOF'
[Service]
ExecStart=
ExecStart=-/sbin/agetty --autologin sheng --noclear %I $TERM
EOF
# tty1 is the first usable local VT. tty0 is the active VT multiplexer.
# Wait for a connected or unknown-status KMS output before starting LightDM.
cat > "$root/usr/local/libexec/sheng-wait-for-display" <<'EOF'
#!/bin/sh
for attempt in $(seq 1 20); do
    for status in /sys/class/drm/card*-*/status; do
        [ -r "$status" ] || continue
        case $(cat "$status") in
            connected|unknown) exit 0 ;;
        esac
    done
    sleep 1
done
exit 1
EOF
chmod 0755 "$root/usr/local/libexec/sheng-wait-for-display"
cat > "$root/etc/systemd/system/lightdm.service.d/20-sheng.conf" <<'EOF'
[Service]
ExecCondition=/usr/local/libexec/sheng-wait-for-display
EOF
cat > "$root/etc/lightdm/lightdm.conf.d/60-sheng.conf" <<'EOF'
[LightDM]
minimum-vt=7

[Seat:*]
user-session=xfce
autologin-user=sheng
autologin-user-timeout=0
greeter-session=lightdm-gtk-greeter
EOF
cat > "$root/etc/xdg/autostart/sheng-onboard.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=On-screen keyboard
Exec=onboard
OnlyShowIn=XFCE;
EOF
chroot "$root" systemctl --root=/ enable getty@tty1.service lightdm.service \
    ssh.service systemd-networkd.service systemd-resolved.service
chroot "$root" systemctl --root=/ set-default graphical.target
chroot "$root" systemctl --root=/ disable systemd-networkd-wait-online.service

# Test effective settings with the temporary package-generated host keys.
install -d -m 0755 "$root/run/sshd"
chroot "$root" /usr/sbin/sshd -t
{
    printf 'Debian architecture: '
    chroot "$root" dpkg --print-architecture
    printf 'Release: '
    cat "$root/etc/debian_version"
    printf 'Kernel ABI: %s\nFirmware revision: %s\n' "$abi" "$firmware_commit"
    printf 'Module count: '
    find "$root/usr/lib/modules/$abi/kernel" -type f -name '*.ko*' | wc -l
    test -s "$root/usr/lib/modules/$abi/modules.dep"
    wc -l "$root/usr/lib/modules/$abi/modules.dep"
    for module in r8152 cdc_ether cdc_ncm asix ax88179_178a; do
        chroot "$root" modprobe --show-depends --set-version "$abi" "$module"
    done
    for file in qcom/a740_sqe.fw qcom/gmu_gen70200.bin qcom/sm8550/sheng/a740_zap.mbn \
        ath12k/WCN7850/hw2.0/amss.bin ath12k/WCN7850/hw2.0/board-2.bin \
        qca/hmtbtfw20.tlv qca/hmtnv20.bin novatek/novatek_nt36532_n81a_fw_csot.bin; do
        test -s "$root/usr/lib/firmware/$file"
        sha256sum "$root/usr/lib/firmware/$file" | sed "s|$root||"
    done
    gzip -dc "$pkg/boot/Image.gz" | sha256sum | sed 's/  -$/  Image/'
    (cd "$pkg/boot" && sha256sum sm8550-xiaomi-sheng.dtb)
    cat "$root/etc/fstab" "$root/etc/hostname"
    test -x "$root/usr/lib/systemd/systemd-growfs"
    test -e "$root/usr/lib/systemd/system/systemd-growfs-root.service"
    test -f "$root/usr/share/xsessions/xfce.desktop"
    test -x "$root/usr/bin/onboard"
    chroot "$root" systemctl --root=/ is-enabled getty@tty1.service lightdm.service \
        ssh.service systemd-networkd.service systemd-resolved.service
    chroot "$root" systemctl --root=/ get-default
    chroot "$root" /usr/sbin/sshd -T | grep -E '^(allowusers|passwordauthentication|permitrootlogin) '
    for account in root sheng; do
        chroot "$root" passwd -S "$account" | awk '$2 == "P" {print $1, "password set"; ok=1} END {exit !ok}'
    done
    printf '\nPackages\n'
    chroot "$root" dpkg-query -W -f='${Package}\t${Version}\n'
} | tee "$output/rootfs-build-verification.txt"

rm -f "$root/etc/ssh/ssh_host_"* "$root/usr/sbin/policy-rc.d"
truncate -s 0 "$root/etc/machine-id"
ln -sfn /etc/machine-id "$root/var/lib/dbus/machine-id"
chroot "$root" apt-get clean
rm -f "$root/var/lib/apt/lists/"*_* "$root/var/cache/lightdm/dmrc/"* "$root/var/log/"*.log
printf '\nUsage before expansion\n' >> "$output/rootfs-build-verification.txt"
df -B1 "$root" >> "$output/rootfs-build-verification.txt"
umount -R "$root"
printf '\nOffline filesystem check\n' >> "$output/rootfs-build-verification.txt"
e2fsck -fn "$image" | tee -a "$output/rootfs-build-verification.txt"
tune2fs -l "$image" | grep -E '^(Filesystem volume name|Filesystem features|Block count|Free blocks|Block size|Filesystem state):' \
    >> "$output/rootfs-build-verification.txt"
# The filesystem contains fresh allocations, so unused extents are zero-filled holes.
gzip -1 -c "$image" > "$output/${image##*/}.gz"
gzip -t "$output/${image##*/}.gz"
(cd "$output" && sha256sum ./*.img.gz > SHA256SUMS.txt && wc -c ./*.img.gz)

# Expand only the working copy to match the documented GPT sector range.
partition_bytes=$(( (257483520 - 240707584 + 1) * 4096 ))
truncate -s "$partition_bytes" "$image"
{
    printf '\nSimulated sda32 expansion (%s bytes)\n' "$partition_bytes"
    resize2fs "$image"
    e2fsck -fn "$image"
    tune2fs -l "$image" | grep -E '^(Block count|Free blocks|Block size|Filesystem state):'
} 2>&1 | tee -a "$output/rootfs-build-verification.txt"
