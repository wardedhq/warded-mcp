//go:build !warded_terminal_approval

package main

// terminalApprovalBuild is false in normal builds: on a machine where no
// native dialog can be shown, changes that give the AI more access are
// refused instead of being approved with a code printed in the terminal
// (which a process driving the terminal can read). Build with
// -tags warded_terminal_approval to accept that weaker approval on
// headless Linux.
const terminalApprovalBuild = false
