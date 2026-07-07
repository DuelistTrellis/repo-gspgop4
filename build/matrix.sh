#!/usr/bin/env bash
# Cumulative phase matrix: each step adds one phase flag on top of the previous, writes its own out exe,
# and reports verified/written. IL counts are measured separately against a single canonical method set.
set -e
cd "$HOME/work/nrs/NETReactorSlayer"
run() { bash run-cp.sh "$1.exe" "${@:2}" >/dev/null 2>&1 || true; printf "%-14s " "$1"; grep -oiE "verified=[0-9]+ written=[0-9]+" "$1.exe.log" | tail -1; }
run m0_raw
run m1_clean   VM_CLEAN=1
run m2_args    VM_CLEAN=1 VM_CLEAN_ARGS=1
run m3_deflat  VM_CLEAN=1 VM_CLEAN_ARGS=1 VM_DEFLATTEN=1
run m4_fold    VM_CLEAN=1 VM_CLEAN_ARGS=1 VM_DEFLATTEN=1 VM_FOLD=1
run m5_coal    VM_CLEAN=1 VM_CLEAN_ARGS=1 VM_DEFLATTEN=1 VM_FOLD=1 VM_COALESCE=1
run m6_copy    VM_CLEAN=1 VM_CLEAN_ARGS=1 VM_DEFLATTEN=1 VM_FOLD=1 VM_COALESCE=1 VM_COPYPROP=1
run m7_algebra VM_CLEAN=1 VM_CLEAN_ARGS=1 VM_DEFLATTEN=1 VM_FOLD=1 VM_COALESCE=1 VM_COPYPROP=1 VM_ALGEBRA=1
run m8_rebind  VM_CLEAN=1 VM_CLEAN_ARGS=1 VM_DEFLATTEN=1 VM_FOLD=1 VM_COALESCE=1 VM_COPYPROP=1 VM_ALGEBRA=1 VM_REBIND=1
run m9_varray  VM_CLEAN=1 VM_CLEAN_ARGS=1 VM_DEFLATTEN=1 VM_FOLD=1 VM_COALESCE=1 VM_COPYPROP=1 VM_ALGEBRA=1 VM_REBIND=1 VM_TRACE_VARRAY=1
echo "DONE"
