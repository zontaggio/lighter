package remote

// RailpackLocked keeps the builder running until the last user finishes.
// The stop must never replace a build's exit status.
func RailpackLocked(command string) string {
	return "exec 9>/root/.docker/buildx/coolify-railpack.lock; if flock -s 9; then :; else exit $?; fi; " + command +
		"; status=$?; if flock -n -x 9; then DOCKER_CONFIG=/root/.docker docker buildx stop coolify-railpack >/dev/null 2>&1; fi; exit $status"
}

// Only one client at a time may bootstrap BuildKit. Other builds can proceed
// together once the bootstrap has waited for the socket.
const RailpackBootstrap = "exec 8>/root/.docker/buildx/coolify-railpack-bootstrap.lock; flock -x 8; DOCKER_CONFIG=/root/.docker docker buildx inspect --bootstrap coolify-railpack >/dev/null 2>&1; flock -u 8"

const RailpackPrune = "if DOCKER_CONFIG=/root/.docker docker buildx inspect coolify-railpack >/dev/null 2>&1; then " + RailpackBootstrap + "; DOCKER_CONFIG=/root/.docker docker buildx prune --builder coolify-railpack -af; fi"

func RailpackHelper(image, command string) string {
	return "docker run --rm -v $HOME/.docker/buildx:/root/.docker/buildx -v /var/run/docker.sock:/var/run/docker.sock " + Quote(image) + " bash -c " + Quote(RailpackLocked(command)) + " 2>/dev/null || true"
}
