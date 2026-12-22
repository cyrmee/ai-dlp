# The Arch machine of the installer tests (run-arch.sh): systemd, the packages ai-dlp 0.6.0
# and the Rust version need, a C compiler for build-arch.sh, and the accounts alice and bob.
#
# Pinned: a dated base image by its digest, and pacman on the same day of the Arch archive.
# On 2026/12/13 mitmproxy is 12.3.1 and gitleaks 8.30.1, as on the machine the trial is for.
# To move it: a new tag and digest, the same date in DAY, and check both versions.
# base-devel-20261213.0.638843
FROM docker.io/library/archlinux@sha256:77c25013573c376b92eb96021aa0e2920d7430c0cb81c44dcfe98838d4b05b4a
ARG DAY=2026/12/13
RUN echo "Server = https://archive.archlinux.org/repos/$DAY/\$repo/os/\$arch" > /etc/pacman.d/mirrorlist \
    && pacman -Syyuu --noconfirm --noprogressbar --disable-download-timeout \
    && pacman -S --needed --noconfirm --noprogressbar --disable-download-timeout \
         mitmproxy gitleaks python-cryptography tesseract tesseract-data-eng poppler \
         nftables iproute2 acl polkit openssh \
    && rm -rf /var/cache/pacman/pkg/* /var/lib/pacman/sync/*
RUN useradd -m alice && useradd -m bob
# First boot would enable these. With no network, waiting for one takes 2 minutes.
RUN systemctl mask systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service \
      systemd-resolved.service systemd-homed.service systemd-firstboot.service
ENV LANG=C.UTF-8
CMD ["/usr/lib/systemd/systemd"]
