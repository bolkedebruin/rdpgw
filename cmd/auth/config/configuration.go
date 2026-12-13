package config

import (
	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/confmap"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
	"log"
	"os"
)

type Configuration struct {
	Users []UserConfig `koanf:"users"`
	Ntlm  NtlmConfig   `koanf:"ntlm"`
}

// NtlmConfig holds the server identity that rdpgw-auth advertises to NTLM
// clients in the CHALLENGE message (TargetName and TargetInfo AV pairs).
// Every field is optional; empty values are derived from the host name
// (see ntlm.NewNTLMAuthWithConfig). These names are informational only:
// password verification uses the domain the client sends in its
// AUTHENTICATE message, not the domain advertised here.
type NtlmConfig struct {
	// NetBIOS computer name (MsvAvNbComputerName), at most 15 characters.
	ServerName string `koanf:"servername"`
	// NetBIOS domain or workgroup name (MsvAvNbDomainName).
	DomainName string `koanf:"domainname"`
	// DNS host name of the server (MsvAvDnsComputerName).
	DnsServerName string `koanf:"dnsservername"`
	// DNS domain name (MsvAvDnsDomainName).
	DnsDomainName string `koanf:"dnsdomainname"`
	// DNS forest name (MsvAvDnsTreeName). Omitted from TargetInfo when empty.
	DnsTreeName string `koanf:"dnstreename"`
}

type UserConfig struct {
	Username             string   `koanf:"username"`
	Password             string   `koanf:"password"`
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
	k.UnmarshalWithConf("Ntlm", &Conf.Ntlm, koanfTag)

	return Conf

}
