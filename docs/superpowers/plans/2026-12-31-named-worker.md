# Manage one Nomad worker through Warden

Approved scope for warden-z6jh. Nomad looks up workers through the node list
before it changes scheduling eligibility. That list deliberately carries no
body through the broker. An operator with a full UUID needs to check the
worker, stop new placements, drain it and restore scheduling after maintenance.

1. Add a named read permission with an exact UUID and a bounded view. Keep
   the ordinary probe and inventory concealed. Check the returned identity
   and reject malformed responses. Verify that generic grants and arbitrary
   queries cannot disclose this view.
2. Add a launcher command that translates the selected operation to the
   enrolled Nomad client. Construct the body internally. Preserve the existing
   grant for each write and accept no caller-supplied body. Exercise the
   launcher and existing authorization boundaries.
3. Review the grant and response boundaries. Run the release checks, obtain
   the normal release approval and upgrade the broker before the CLI.
4. Confirm the approved worker's status through the new read. Verify an
   authorized scheduling change by reading the same worker again. Keep
   unrelated workers and workloads untouched.
