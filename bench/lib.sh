# shellcheck shell=sh
# What the benchmark scripts share. They read it from their own directory.

# The ids of a process and of all processes below it.
tree() {
    echo "$1"
    for child in $(cat "/proc/$1/task/"*/children 2>/dev/null); do tree "$child"; done
}

# The sum of a field over the processes whose ids arrive on standard input. Prints
# an empty line when none of them has the field.
total() { # <file in /proc/PID> <field>
    while read -r pid; do cat "/proc/$pid/$1"; done | awk -v field="$2" '$1 == field {s += $2} END {print s}'
}

# The rest is for the comparisons, which measure the container ampulex-compared.
group() { echo "/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' ampulex-compared).scope"; }
# The proportional memory of all processes, in MiB. The counters of the group
# leave out pages of files that an earlier container read first.
memory() { total smaps_rollup Pss: < "$(group)/cgroup.procs" | awk '{printf "%.1f", $1 / 1024}'; }
cpu() { awk '/^usage_usec/ {print $2}' "$(group)/cpu.stat"; }
drop_caches() { sync; echo 3 > /proc/sys/vm/drop_caches; }
# Prints the median of each measurement of each program in results.tsv.
medians() { # <rounds> <width of the measurement> <width of the program>
    echo
    echo "Medians of $1 rounds, from $PWD/results.tsv"
    sort -t "$(printf '\t')" -k2,2 -k1,1 -k3,3g results.tsv | awk -F '\t' -v format="%-$2s %-$3s %s\n" '
        function flush() { if (count) printf format, what, who, value[int((count + 1) / 2)] }
        $1 != who || $2 != what { flush(); count = 0; who = $1; what = $2 }
        { value[++count] = $3 } END { flush() }'
}
