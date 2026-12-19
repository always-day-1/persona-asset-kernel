package procenv

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// ConfigureProcessGroup puts the child in its own process group and arranges
// context cancellation to kill the WHOLE group (including grandchildren such
// as shells and their children), with a bounded WaitDelay so a surviving
// descendant holding the stdout pipe cannot pin cmd.Wait forever.
//
// The agent worktree path uses the same semantics; command pools and the doc
// provider previously lacked them and could leave grandchildren attached to
// inherited pipes.
func ConfigureProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		// Negative pid targets the child's process group.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
}

// KillProcessGroup force-kills the child's process group after a run, best
// effort. Callers that already configured the group can invoke this after
// Wait to reap any survivor that outlived the cancel signal.
func KillProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
