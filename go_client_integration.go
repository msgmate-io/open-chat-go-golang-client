package goclientintegration

import (
	_ "embed"
	"strings"

	"git.msgmate.io/open-chat/open-chat-go-golang-client/cliintegration"
	"git.msgmate.io/open-chat/open-chat-go-integration-interface/integrationinterface"
)

//go:embed README.md
var readmeMarkdown string

func init() {
	integrationinterface.MustRegister(integrationinterface.Definition{
		Name:           "go_client_integration",
		AdminOnly:      false,
		UserAccessible: false,
		ReadmeMarkdown: strings.TrimSpace(readmeMarkdown),
		CLICommands: []integrationinterface.CLICommand{
			{
				Name:    "client",
				Command: cliintegration.ClientCli,
			},
		},
	})
}
