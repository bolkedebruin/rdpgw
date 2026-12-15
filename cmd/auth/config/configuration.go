package config

import (
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"log"
	"os"
)

// Configuration is the configuration of rdpgw-auth.
type Configuration struct {
	// Users is the list of users for NTLM authentication. rdpgw-auth does
	// not use this list for PAM (local) authentication.
	Users []UserConfig `koanf:"users"`
}

// UserConfig holds the user name and the password of one user for NTLM
// authentication.
//
// Security: the file holds the passwords in plain text. Only the user that
// runs rdpgw-auth must be able to read it.
type UserConfig struct {
	// Username is the user name. rdpgw-auth compares it with the user name
	// that the client sends, case-sensitive. It ignores the domain that the
	// client sends.
	Username string `koanf:"username"`
	// Password is the password of the user, in plain text. rdpgw-auth
	// refuses a user with an empty password.
	Password string `koanf:"password"`
}

var Conf Configuration

func Load(configFile string) Configuration {

	var k = koanf.New(".")

	k.Load(confmap.Provider(map[string]interface{}{}, "."), nil)

	if _, err := os.Stat(configFile); os.IsNotExist(err) {
		log.Printf("Config file %s not found, skipping config file", configFile)
	} else {
		if err := k.Load(file.Provider(configFile), yaml.Parser()); err != nil {
			log.Fatalf("Error loading config from file: %v", err)
		}
	}

	koanfTag := koanf.UnmarshalConf{Tag: "koanf"}
	k.UnmarshalWithConf("Users", &Conf.Users, koanfTag)

	return Conf

}
