#!/bin/sh
# What the processes of a node's containers have in memory that can run, for `kube-noob posture threads` (format 1).
#
# Run it on a node as root and keep what it prints:
#
#     sh node-threads.sh > NODE.txt
#
# It reads /proc and prints to standard output. It writes no file, changes nothing, stops no process, attaches to none
# and uses no network. It does not read what is IN memory, a command line, an environment, a file of a container or a
# token. What it prints of each process in a container: its program's path, its name, ids, capabilities, seccomp state
# and who traces it; of its memory only the parts that can run, with the file they come from and how much was changed;
# of each thread its name, ids, capabilities, seccomp state and where in memory it is; and how many io_uring it has.
#
# It works with any POSIX shell, busybox included. `awk`, `readlink`, `cat`, `ls` and `id` are the only programs it
# starts. Large processes take time to read: about a second for one with 10,000 mappings.

set -u
LC_ALL=C
export LC_ALL
proc=${1:-/proc}

if [ "$#" -eq 0 ] && [ "$(id -u)" != 0 ]; then
    echo "node-threads: run it as root, or it cannot see the processes of others" >&2
    exit 1
fi

h4='[0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
h16=$h4$h4$h4$h4
id64=$h16$h16$h16$h16

group() { # the cgroup of a process, when it is one of a container
    path=
    while IFS= read -r line; do
        # shellcheck disable=SC2254  # a pattern, on purpose
        case $line in
        *crio-conmon-*) ;;
        *$id64*) path=${line#*:*:} ;;
        esac
    done 2>/dev/null <"$1/cgroup" || :
}

link() { # where a link goes, on one line: a file may have a new line in its name
    readlink "$1" 2>/dev/null | awk 'NR > 1 { printf "\\n" } { gsub(/\t/, "\\t"); printf "%s", $0 }'
}

printf 'kube-noob-node-threads\t1\n'
printf 'node\tkernel/hostname\t%s\n' "$(cat "$proc/sys/kernel/hostname" 2>/dev/null)"
count=0
for dir in "$proc"/[0-9]*; do
    group "$dir"
    [ -n "$path" ] || continue
    pid=${dir##*/}
    printf 'process\t%s\t%s\n' "$pid" "$path"
    printf 'exe\t%s\n' "$(link "$dir/exe")"
    awk -F '\t' '/^(Name|State|PPid|TracerPid|NSpid|Uid|CapEff|NoNewPrivs|Seccomp|Threads):/ {
        key = $1; sub(/:$/, "", key); sub(/^[^\t]*\t/, ""); gsub(/\t/, " "); print "status\t" key "\t" $0 }' "$dir/status" 2>/dev/null
    tracer=$(awk '/^TracerPid:/ { print $2 }' "$dir/status" 2>/dev/null)
    if [ "${tracer:-0}" != 0 ]; then
        group "$proc/$tracer"
        printf 'tracer\t%s\t%s\t%s\n' "$tracer" "$(link "$proc/$tracer/exe")" "$path"
    fi
    # Only what can run. smaps says how much of a file's part is no longer the file's.
    awk '
        function told() { if (runs) print "map\t" where "\t" may "\t" inode "\t" own "\t" path }
        /^[0-9a-f]+-[0-9a-f]+ / {
            told(); where = $1; may = $2; inode = $5; own = 0; runs = (may ~ /x/)
            path = $0; for (i = 0; i < 5; i++) sub(/^[^ ]+ +/, "", path); if (NF < 6) path = ""
            next
        }
        runs && /^Anonymous:/ { own = $2 }
        END { told(); print "maps\t" NR }' "$dir/smaps" 2>/dev/null
    for task in "$dir"/task/[0-9]*; do
        at=
        [ -r "$task/syscall" ] && { IFS= read -r at 2>/dev/null <"$task/syscall" || :; }
        awk -v tid="${task##*/}" -v at="${at##* }" '
            /^Name:/ { sub(/^Name:\t/, ""); name = $0 }
            /^Uid:/ { uid = $3 } /^CapEff:/ { cap = $2 } /^Seccomp:/ { sec = $2 } /^NoNewPrivs:/ { nnp = $2 }
            END { if (uid != "") print "thread\t" tid "\t" uid "\t" cap "\t" sec "\t" nnp "\t" at "\t" name }
        ' "$task/status" 2>/dev/null
    done
    # shellcheck disable=SC2012  # the links of numbers, never a name that somebody chose
    printf 'rings\t%s\n' "$(ls -l "$dir/fd" 2>/dev/null | awk '/anon_inode:\[io_uring\]$/ { n++ } END { print n + 0 }')"
    printf 'end\t%s\n' "$pid"
    count=$((count + 1))
done
printf 'done\t%s\n' "$count"
