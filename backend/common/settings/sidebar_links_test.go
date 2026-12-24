package settings

import (
	"strings"
	"testing"
)

func TestSidebarDefaultsKeepHelpWithoutReleaseLink(t *testing.T) {
	prev := Config
	t.Cleanup(func() { Config = prev })
	Config = SetDefaults(false)
	Config.Frontend.ExternalLinks = []ExternalLink{{Text: "Company", Url: "/help"}}
	setupFrontend(false)
	var help, custom bool
	for _, link := range Config.Frontend.ExternalLinks {
		if strings.Contains(link.Url, "github.com") {
			t.Error("default release entry still visible")
		}
		help = help || link.Url == "help prompt"
		custom = custom || link.Text == "Company"
	}
	if !help || !custom {
		t.Fatal("help or configured links missing")
	}
}
