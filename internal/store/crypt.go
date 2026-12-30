package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

// Crypt reads and writes the encryption format of Laravel (AES-256-CBC with an HMAC), with the same APP_KEY,
// so the encrypted columns of a Coolify database can be copied as they are.
type Crypt struct {
	key   []byte
	block cipher.Block
}

func NewCrypt(appKey string) (*Crypt, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(appKey, "base64:"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("APP_KEY must be base64: followed by 32 bytes in base64")
	}
	block, err := aes.NewCipher(key)
	return &Crypt{key, block}, err
}

type payload struct {
	IV    string `json:"iv"`
	Value string `json:"value"`
	MAC   string `json:"mac"`
	Tag   string `json:"tag"`
}

func (c *Crypt) mac(iv, value string) string {
	h := hmac.New(sha256.New, c.key)
	h.Write([]byte(iv + value))
	return hex.EncodeToString(h.Sum(nil))
}

func (c *Crypt) Encrypt(plain string) string {
	iv := make([]byte, aes.BlockSize)
	rand.Read(iv)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	data := append([]byte(plain), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(c.block, iv).CryptBlocks(data, data)
	p := payload{IV: base64.StdEncoding.EncodeToString(iv), Value: base64.StdEncoding.EncodeToString(data)}
	p.MAC = c.mac(p.IV, p.Value)
	out, _ := json.Marshal(p)
	return base64.StdEncoding.EncodeToString(out)
}

var errDecrypt = errors.New("the value cannot be decrypted with this APP_KEY")

func (c *Crypt) Decrypt(text string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(text)
	var p payload
	if err != nil || json.Unmarshal(raw, &p) != nil || !hmac.Equal([]byte(c.mac(p.IV, p.Value)), []byte(p.MAC)) {
		return "", errDecrypt
	}
	iv, err1 := base64.StdEncoding.DecodeString(p.IV)
	data, err2 := base64.StdEncoding.DecodeString(p.Value)
	if err1 != nil || err2 != nil || len(iv) != aes.BlockSize || len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return "", errDecrypt
	}
	cipher.NewCBCDecrypter(c.block, iv).CryptBlocks(data, data)
	pad := int(data[len(data)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(data) {
		return "", errDecrypt
	}
	return string(data[:len(data)-pad]), nil
}

// Reencrypt visits raw columns, including soft-deleted records. A missing
// previous key rolls the whole transaction back.
func (d *DB) Reencrypt(previous string, dry bool) (int, error) {
	var keys []*Crypt
	for _, key := range strings.Split(previous, ",") {
		if strings.TrimSpace(key) == "" {
			continue
		}
		c, err := NewCrypt(strings.TrimSpace(key))
		if err != nil {
			return 0, err
		}
		keys = append(keys, c)
	}
	rotate := func(value string) (string, error) {
		if _, err := d.crypt.Decrypt(value); err == nil {
			return value, nil
		}
		for _, key := range keys {
			if plain, err := key.Decrypt(value); err == nil {
				return d.crypt.Encrypt(plain), nil
			}
		}
		return "", errDecrypt
	}
	count := 0
	err := d.Tx(func(tx *DB) error {
		for _, table := range sortedKeys(d.tables) {
			for _, col := range d.tables[table].Cols {
				name := table + "." + col.Name
				switch name {
				case "oauth_settings.client_secret", "users.two_factor_secret", "users.two_factor_recovery_codes", "gitlab_apps.webhook_token":
				default:
					if col.Kind != Encrypted && col.Kind != EncryptedJSON {
						continue
					}
				}
				field := "\"" + col.Name + "\""
				for _, r := range tx.Rows("SELECT rowid," + field + " FROM " + table + " WHERE " + field + " IS NOT NULL") {
					value := String(r[1])
					if value == "" || name == "gitlab_apps.webhook_token" && !strings.HasPrefix(value, "eyJpdiI6") {
						continue
					}
					next, err := rotate(value)
					if err == nil && name == "server_settings.sentinel_token" {
						inner, _ := d.crypt.Decrypt(next)
						var token string
						token, err = rotate(inner)
						if token != inner {
							next = d.crypt.Encrypt(token)
						}
					}
					if err != nil {
						return errors.New("cannot decrypt " + name + " with APP_KEY or APP_PREVIOUS_KEYS")
					}
					if next == value {
						continue
					}
					count++
					if !dry {
						tx.Exec("UPDATE "+table+" SET "+field+"=? WHERE rowid=?", next, r[0])
					}
				}
			}
		}
		return nil
	})
	return count, err
}
