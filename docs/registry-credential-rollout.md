# Registry credential rollout

Registry dispatch and retries, including the SSH proxy playbook and queued
setup jobs, must be held for the whole switch. Account for pending and running
jobs before replacing either side. Install the protected host-local credential
configuration, update all Agent recipients and the exactly pinned NODE-4
controller, then switch Press while dispatch remains held.

Old Press sends inline credentials that this Agent refuses at job admission.
New Press sends references that old Agents cannot resolve. This Agent has no
legacy fallback. The mixed versions must never handle registry jobs. Before
reopening, verify both versions and use a dummy credential to exercise pull,
push, and SSH proxy setup, including failure, and count-scan the artifacts.

For rollback, close dispatch before reverting anything and keep it closed on
both sides throughout. If both sides must revert, also revert the controller
to the compatible pinned release. Do not reopen registry work on the old pair
that persisted credentials. A fully compatible and tested secure pair is
required to reopen.
