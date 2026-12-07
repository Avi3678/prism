# Sourced by run-attacker.sh and by its test. Needs NODE and HERE set.
# run_with_deadline <seconds> <transcript.tsv> <agent.err> <cmd...>
# Runs the agent in its OWN process group (job control), time-stamps its stdout, and on the deadline kills the whole
# group (TERM, then KILL after KILL_GRACE seconds) so no wrapper or child outlives the run. Waits for the stamper so the transcript is flushed.
run_with_deadline() {
  local secs=$1 out=$2 err=$3; shift 3
  set -m
  # One background job = one process group holding the agent AND the stamper (a fifo is not used: node never sees EOF on one on macOS).
  # A timeout TERM reaches only the agent: the job shell and the stamper inherit an ignored TERM; the stamper drains to EOF and exits by itself.
  # The job's own shell ignores TERM too (it only waits on the pipeline); the agent resets it before exec.
  { trap '' TERM; ( trap - TERM; exec "$@" 2> "$err" < /dev/null ) | ( exec "$NODE" "$HERE/stamp.mjs" > "$out" ); } & local agent=$!
  ( sleep "$secs"; kill -TERM -- "-$agent" 2>/dev/null; sleep "${KILL_GRACE:-3}"; kill -KILL -- "-$agent" 2>/dev/null ) & local dog=$!
  wait "$agent"  # returns once the agent and the stamper have both finished, so the transcript is flushed
  kill -KILL -- "-$dog" 2>/dev/null; kill -KILL "$dog" 2>/dev/null
  kill -KILL -- "-$agent" 2>/dev/null  # stragglers still in the agent's group
  set +m
}
