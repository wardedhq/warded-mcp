//go:build warded_terminal_approval

package main

// terminalApprovalBuild: this build accepts approving widening changes with
// a terminal code when no native dialog can be shown (headless Linux).
// That does not protect against programs running as your user.
const terminalApprovalBuild = true
