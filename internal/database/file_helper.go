package database

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

// ContainerFiles uses the container's own tools when available. For images
// without sh, match PID 1's identity so the helper can reach its root.
func ContainerFiles(ctx context.Context, a *app.App, server *store.Row, id string) (prefix, root string, err error) {
	docker := "docker "
	if server.Str("user") != "" && server.Str("user") != "root" {
		docker = "sudo docker "
	}
	exec := docker + "exec -i " + remote.Quote(id) + " "
	res, err := a.Remote.Do(ctx, remote.Call{Server: server, Command: exec + "sh -c 'command -v stat >/dev/null || exit 127'"})
	if err != nil {
		return "", "", err
	}
	if res.Code == 0 {
		return exec, "", nil
	}
	if res.Code != 126 && res.Code != 127 && !strings.Contains(res.Stderr, "executable file not found") {
		return "", "", remote.Failure(res)
	}
	status, err := remote.Run(ctx, a.Remote, server, "sh -ec "+remote.Quote("pid=$(docker inspect --format '{{.State.Pid}}' "+remote.Quote(id)+"); test \"$pid\" -gt 0; cat /proc/$pid/status"))
	if err != nil {
		return "", "", err
	}
	identity, err := helperIdentity(status)
	if err != nil {
		return "", "", err
	}
	return docker + "run -i --rm --pid " + remote.Quote("container:"+id) + identity + " --security-opt no-new-privileges --network none --ipc none --read-only --log-driver none --pids-limit 64 --label coolify.file-browser=true --entrypoint '' " + remote.Quote(a.HelperImage+":"+a.HelperTag()) + " ", "/proc/1/root", nil
}

func helperIdentity(status string) (string, error) {
	fields := map[string][]string{}
	for line := range strings.Lines(status) {
		key, value, _ := strings.Cut(line, ":")
		fields[key] = strings.Fields(value)
	}
	bad := errors.New("Could not read the user of the container process.")
	if len(fields["Uid"]) < 2 || len(fields["Gid"]) < 2 || len(fields["CapPrm"]) != 1 {
		return "", bad
	}
	uid, gid := fields["Uid"][1], fields["Gid"][1]
	mask, err := strconv.ParseUint(fields["CapPrm"][0], 16, 64)
	if err != nil {
		return "", bad
	}
	for _, id := range append([]string{uid, gid}, fields["Groups"]...) {
		if _, err := strconv.ParseUint(id, 10, 32); err != nil {
			return "", bad
		}
	}
	args := " --user " + uid + ":" + gid
	for _, group := range fields["Groups"] {
		if group != gid {
			args += " --group-add " + group
		}
	}
	args += " --cap-drop ALL"
	// Linux capability numbers from linux/capability.h.
	caps := strings.Fields("CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP LINUX_IMMUTABLE NET_BIND_SERVICE NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT SYS_ADMIN SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE MAC_ADMIN SYSLOG WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE")
	for bit, name := range caps {
		if mask&(1<<bit) != 0 {
			args += " --cap-add " + name
		}
	}
	return args, nil
}
