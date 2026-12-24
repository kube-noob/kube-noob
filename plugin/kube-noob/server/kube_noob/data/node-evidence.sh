#!/bin/sh
# What the kernel of a node really applies to its containers, for `kube-noob posture applied` (format 1).
#
# Run it on a node as root and keep what it prints:
#
#     sh node-evidence.sh > NODE.txt
#
# It reads /proc and /sys and prints to standard output. It writes no file, changes nothing, starts nothing in a
# container and uses no network. It does not read a process's command line or environment, a file of a container, or a
# token. What it prints of each process in a container: its name, ids, capabilities, seccomp and no_new_privs state,
# security label and namespaces; of each container: its mount points with their options, and its memory and CPU limits.
#
# It works with any POSIX shell, busybox included. `cat`, `stat`, `find` and `id` are the only programs it starts.

set -u
LC_ALL=C
export LC_ALL
proc=${1:-/proc}
sys=${2:-/sys}

if [ "$#" -eq 0 ] && [ "$(id -u)" != 0 ]; then
    echo "node-evidence: run it as root, or it cannot see the processes of others" >&2
    exit 1
fi

first() { # the first line of a file, or nothing
    line=
    if [ -r "$1" ]; then
        IFS= read -r line 2>/dev/null <"$1" || :
    fi
}

namespaces() { # the namespaces of a process, by inode, in the order of the list
    stat -L -c '%i' "$1/ns/mnt" "$1/ns/pid" "$1/ns/net" "$1/ns/ipc" "$1/ns/uts" "$1/ns/user" 2>/dev/null
}

h4='[0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
h16=$h4$h4$h4$h4
id64=$h16$h16$h16$h16

printf 'kube-noob-node-evidence\t1\n'
for fact in kernel/osrelease kernel/hostname kernel/cap_last_cap; do
    # Not `first`: a shell that reads one byte at a time gets the first digit of a number here and then an end.
    printf 'node\t%s\t%s\n' "$fact" "$(cat "$proc/sys/$fact" 2>/dev/null)"
done
first "$sys/fs/selinux/enforce"
printf 'node\tselinux/enforce\t%s\n' "$line"
first "$sys/module/apparmor/parameters/enabled"
printf 'node\tapparmor/enabled\t%s\n' "$line"
# shellcheck disable=SC2046  # six numbers, split on purpose
set -- $(namespaces "$proc/1")
printf 'node\tnamespaces\t%s\n' "$*"
own=${2:-}

seen=' '
count=0
for dir in "$proc"/[0-9]*; do
    first "$dir/cgroup"
    path=
    other=
    while IFS= read -r line; do
        other=${line#*:*:}
        # shellcheck disable=SC2254  # a pattern, on purpose
        case $line in
        *crio-conmon-*) ;;
        *$id64*) path=${line#*:*:} ;;
        esac
    done 2>/dev/null <"$dir/cgroup" || :
    if [ -z "$path" ]; then
        # Not a container by its cgroup. One that somebody started without Kubernetes may have any name, and still has
        # process numbers of its own.
        # shellcheck disable=SC2046
        set -- $(namespaces "$dir")
        if [ "$#" -ne 6 ] || [ -z "$own" ] || [ "$2" = "$own" ]; then continue; fi
        path=${other:-/}
    fi

    printf 'process\t%s\t%s\n' "${dir##*/}" "$path"
    while IFS= read -r line; do
        case $line in
        Name:* | Uid:* | Gid:* | Groups:* | NSpid:* | Cap*:* | NoNewPrivs:* | Seccomp:*) printf 'status\t%s\n' "$line" ;;
        esac
    done 2>/dev/null <"$dir/status" || :
    first "$dir/attr/current"
    printf 'label\t%s\n' "$line"
    first "$dir/stat"
    # shellcheck disable=SC2086  # numbers after the program's name, split on purpose
    set -- ${line##*)}
    [ "$#" -ge 20 ] && shift 19 && printf 'started\t%s\n' "$1"
    # shellcheck disable=SC2046
    set -- $(namespaces "$dir")
    printf 'namespaces\t%s\n' "$*"
    if [ "$#" -eq 6 ]; then
        case $seen in
        *" u$6 "*) ;;
        *)
            seen="${seen}u$6 "
            while read -r inside outside many; do
                printf 'uidmap\t%s\t%s\t%s\t%s\n' "$6" "$inside" "$outside" "$many"
            done 2>/dev/null <"$dir/uid_map" || :
            ;;
        esac
        case $seen in
        *" m$1 "*) ;;
        *)
            seen="${seen}m$1 "
            while read -r _ _ _ _ point options _; do
                printf 'mount\t%s\t%s\t%s\n' "$1" "$point" "$options"
            done 2>/dev/null <"$dir/mountinfo" || :
            ;;
        esac
    fi
    printf 'end\t%s\n' "${dir##*/}"
    count=$((count + 1))
done

find "$sys/fs/cgroup" -type d -name "*$id64*" 2>/dev/null | while IFS= read -r dir; do
    case $dir in *crio-conmon-*) continue ;; esac
    for name in memory.max cpu.max memory.limit_in_bytes cpu.cfs_quota_us cpu.cfs_period_us; do
        [ -r "$dir/$name" ] || continue
        first "$dir/$name"
        printf 'limit\t%s\t%s\t%s\n' "${dir##*/}" "$name" "$line"
    done
done
printf 'done\t%s\n' "$count"
