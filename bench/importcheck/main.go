// The import benchmark serves the API without starting workers or the scheduler.
// This keeps the timestamp and reachability of the imported server unchanged.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

func main() {
	a, err := app.New(app.ConfigFromEnv())
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	var cols [][2]string
	if err = json.NewDecoder(os.Stdin).Decode(&cols); err != nil {
		log.Fatal(err)
	}
	for _, pair := range cols {
		table, key := pair[0], pair[1]
		if !a.DB.Table(table).Has(key) {
			log.Fatal("unknown column")
		}
		hashes := []string{}
		for _, row := range a.DB.Rows("SELECT id, " + key + " FROM " + table + " WHERE " + key + " IS NOT NULL ORDER BY id") {
			raw := row[1].(string)
			v, err := a.DB.Crypt().Decrypt(raw)
			if err != nil {
				if raw != "" && !json.Valid([]byte(raw)) {
					log.Fatalf("cannot decrypt %s.%s", table, key)
				}
				v = raw
			}
			h := hmac.New(sha256.New, []byte(a.AppKey))
			fmt.Fprintf(h, "%v:%s", row[0], v)
			hashes = append(hashes, fmt.Sprintf("%x", h.Sum(nil)))
		}
		json.NewEncoder(os.Stdout).Encode(hashes)
	}
	// The Docker DNS alias "host" is available inside the baseline network only.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				cmd := exec.Command("docker", "exec", "-i", "coolify-baseline"+os.Getenv("SLOT")+"-host-1", "nc", "127.0.0.1", "22")
				cmd.Stdin, cmd.Stdout = conn, conn
				cmd.Run()
			}()
		}
	}()
	a.Remote.(*remote.SSH).Address = func(s *store.Row) string {
		if s.Str("ip") == "host" {
			s.Set("port", listener.Addr().(*net.TCPAddr).Port)
			return "127.0.0.1"
		}
		return s.Str("ip")
	}
	log.Fatal(http.ListenAndServe(a.Listen, api.New(a)))
}
