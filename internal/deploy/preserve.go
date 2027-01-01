package deploy

import (
	"path"
	"strings"

	"github.com/zontaggio/lighter/internal/remote"
)

// Copy a checkout into a suffixed bind mount without following links in
// either tree. Merge directories so data created by the application survives.
const mergeMount = `
set -eu
[ -e "$src" ] && [ ! -L "$src" ] || exit 0
root=$(realpath "$base")
case "$(realpath "$src")" in "$root"/*) ;; *) exit 0 ;; esac
mkdir -p "${dest%/*}"
[ "$(realpath "${dest%/*}")" = "${dest%/*}" ] || exit 1
merge() (
 if [ -L "$2" ]; then rm -f "$2"; fi
 if [ -d "$1" ] && [ ! -L "$1" ]; then
  if [ -e "$2" ] && [ ! -d "$2" ]; then rm -f "$2"; fi
  mkdir -p "$2"
  for item in "$1"/* "$1"/.[!.]* "$1"/..?*; do
   [ -e "$item" ] || [ -L "$item" ] || continue
   merge "$item" "$2/${item##*/}"
  done
 elif [ -f "$1" ] || [ -L "$1" ]; then
  if [ -d "$2" ]; then rmdir "$2" 2>/dev/null || exit 0; fi
  rm -f "$2"
  cp -Pp "$1" "$2"
 fi
)
merge "$src" "$dest"`

func mountCopy(base, src, dest string) string {
	return "sh -c " + remote.Quote("base="+remote.Quote(base)+"; src="+remote.Quote(src)+"; dest="+remote.Quote(dest)+";"+mergeMount)
}

const removeOutsideLinks = `
set -eu
root=$(realpath "$dir")
[ "$root" = "$dir" ] && [ "$dir" != / ] || exit 1
find "$dir" -type l -exec sh -c '
 root=$1; shift
 for link do
  case "$(realpath "$link" 2>/dev/null)" in "$root"|"$root"/*) ;; *) rm -f "$link";; esac
 done' sh "$root" {} +
`

func (d *deployment) preserveCheckout() {
	if !d.s.Bool("is_preserve_repository_enabled") || d.server.ID() != d.builder.ID() {
		return
	}
	d.host("docker cp " + remote.Quote(d.id+":"+d.work+"/.") + " " + remote.Quote(d.dir))
	if d.fork() {
		d.host("sh -c " + remote.Quote("dir="+remote.Quote(d.dir)+";"+removeOutsideLinks))
	}
	base := path.Join(d.a.BasePath, "applications", d.uuid)
	for _, f := range d.files() {
		if f.Bool("is_host_file") || d.pr != 0 && !f.Bool("is_preview_suffix_enabled") {
			continue
		}
		mount := path.Clean(f.Str("fs_path"))
		rel, ok := strings.CutPrefix(mount, base+"/")
		if !ok || rel == "" {
			continue
		}
		src := path.Join(d.dir, rel)
		if d.pr != 0 {
			d.host(mountCopy(d.dir, src, d.filePath(f)))
			continue
		}
		state := d.call(d.server, "stat -c '%F' "+remote.Quote(src), true)
		if state == "directory" && !f.Bool("is_directory") {
			d.a.DB.Update(f, map[string]any{"is_directory": true, "content": nil})
		} else if state == "regular file" && f.Bool("is_directory") {
			d.a.DB.Update(f, map[string]any{"is_directory": false, "is_based_on_git": true})
		}
	}
}
