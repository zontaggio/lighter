package remote

import "regexp"

func RemoveContainer(name string) string {
	return "bash -c " + Quote(`if command -v timeout >/dev/null 2>&1; then output=$(timeout -k 10s 60s docker rm -f `+Quote(name)+` 2>&1); exit_code=$?; else output=''; exit_code=124; fi; if [ "$exit_code" -eq 124 ]; then echo '__COOLIFY_CONTAINER_REMOVE_TIMEOUT__'; elif [ "$exit_code" -ne 0 ] && printf '%s' "$output" | grep -q 'No such container:'; then exit 0; elif [ "$exit_code" -ne 0 ]; then printf '%s\n' "$output" >&2; else printf '%s\n' "$output"; fi; exit $exit_code`)
}

func ignoreMissing(command, message string) string {
	return "bash -c " + Quote(`{ errors=$({ `+command+`; } 2>&1 1>&3 3>&-); exit_code=$?; } 3>&1; if [ "$exit_code" -ne 0 ] && [ -n "$errors" ] && ! printf '%s\n' "$errors" | grep -Ev `+Quote(message)+` | grep -q .; then exit 0; fi; if [ -z "$errors" ]; then exit $exit_code; fi; if [ "$exit_code" -ne 0 ]; then printf '%s\n' "$errors" >&2; else printf '%s\n' "$errors"; fi; exit $exit_code`)
}

func IgnoreMissingContainer(command string) string {
	return ignoreMissing(command, "No such container:")
}

func RemoveNetwork(name string) string {
	return ignoreMissing("docker network rm "+Quote(name), regexp.QuoteMeta("network "+name+" not found"))
}
