#!/bin/busybox sh
# PID 1 of the PlugScope guest: prepares the environment, runs the job and powers off.

/bin/busybox mkdir -p /proc /sys /dev /tmp /run
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sys /sys
/bin/busybox mount -t devtmpfs dev /dev 2>/dev/null
/bin/busybox --install -s
mount -t tmpfs -o mode=1777 tmp /tmp

OUT=/dev/console
for dev in /dev/hvc0 /dev/ttyS0; do
    if [ -c "$dev" ]; then OUT="$dev"; break; fi
done

if [ -f /lib/plugscope-modules/order ]; then
    while read -r mod; do
        if [ -n "$mod" ] && ! grep -q "^$mod " /proc/modules; then
            insmod "/lib/plugscope-modules/$mod.ko" 2>/tmp/insmod.err || echo "PLUGSCOPE-WARN insmod $mod: $(cat /tmp/insmod.err)" > "$OUT"
        fi
    done < /lib/plugscope-modules/order
fi
# Only the supervisor may write the report channel.
chmod 600 /dev/console /dev/hvc* /dev/ttyS* /dev/tty* 2>/dev/null

ip link set lo up 2>/dev/null
hostname localhost
mkdir -p /data /storage
chmod 755 /data /storage
chmod 700 /job

export HOME=/root PATH=/usr/bin:/bin:/usr/sbin:/sbin PYTHONDONTWRITEBYTECODE=1 PYTHONUTF8=1

if [ -f /job/config.json ]; then
    python3 -B /opt/plugscope/supervisor.py > "$OUT" 2>&1
else
    {
        echo "PLUGSCOPE-BOOT-OK"
        uname -a
        python3 -c 'import sys, ssl, requests, cryptography; print("python", sys.version.split()[0], "requests", requests.__version__)'
        echo "PLUGSCOPE-END"
    } > "$OUT" 2>&1
fi

sync
poweroff -f
