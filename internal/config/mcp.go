package config

import (
	"encoding/json"
	"os"
)

// MCPSettings лежит в каталоге данных отдельно от config.json.
// Перезагрузка правил, в том числе через MCP, этот файл не читает.
type MCPSettings struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
}

func LoadMCP(path string) (MCPSettings, error) {
	var settings MCPSettings
	b, err := os.ReadFile(path)
	if err != nil {
		return settings, err
	}
	err = json.Unmarshal(b, &settings)
	return settings, err
}

func (s MCPSettings) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'))
}
