package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fairway/internal/admin"
	"fairway/internal/config"
	"fairway/internal/diagnostics"
)

const defaultAddress = "127.0.0.1:7772"

// Controller управляет только отдельным HTTP-сервером MCP. Его контекст
// принадлежит процессу Fairway, а не запросу, включившему MCP.
type Controller struct {
	mu       sync.Mutex
	ctx      context.Context
	path     string
	logger   *log.Logger
	handler  http.Handler
	server   *http.Server
	listener net.Listener
	cancel   context.CancelFunc
	status   diagnostics.MCPStatus
}

// Attach вызывается один раз перед запуском панели. Сохранённый выбор
// администратора важнее стартового адреса, в частности после отключения MCP.
func Attach(ctx context.Context, panel *admin.Server, logger *log.Logger, dataDir, flagAddr string) *Controller {
	c := &Controller{ctx: ctx, logger: logger, path: filepath.Join(dataDir, "mcp.json")}
	panel.MCP = c
	c.status.Address = defaultAddress
	if flagAddr == "off" {
		c.status.Locked = true
		return c
	}
	c.handler = Handler(panel, logger)
	settings, err := config.LoadMCP(c.path)
	if errors.Is(err, os.ErrNotExist) {
		settings = config.MCPSettings{Enabled: flagAddr != "", Address: flagAddr}
		err = nil
	}
	if err == nil {
		if settings.Address != "" {
			c.status.Address = settings.Address
		}
		if settings.Enabled {
			err = c.apply(true, c.status.Address, false)
		}
	}
	if err != nil {
		c.status.Error = err.Error()
		logger.Printf("MCP disabled: %v", err)
	}
	context.AfterFunc(ctx, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.stop()
	})
	return c
}

func (c *Controller) Status() diagnostics.MCPStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

func (c *Controller) Set(enabled bool, address string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.status.Locked {
		return errors.New("MCP disabled by -mcp off")
	}
	if err := c.ctx.Err(); err != nil {
		return err
	}
	address = strings.TrimSpace(address)
	if !enabled || address == "" {
		address = c.status.Address
	}
	return c.apply(enabled, address, true)
}

// При ошибке привязки или сохранения старый сервер остаётся доступен.
// Новый порт начинает обслуживать запросы только после записи настроек.
func (c *Controller) apply(enabled bool, address string, persist bool) error {
	var ln net.Listener
	if enabled && (c.server == nil || address != c.status.Address) {
		var err error
		ln, err = Listen(address)
		if err != nil {
			return err
		}
		if _, port, _ := net.SplitHostPort(address); port == "0" {
			address = ln.Addr().String()
		}
	}
	if persist {
		settings := config.MCPSettings{Enabled: enabled, Address: address}
		if err := settings.Save(c.path); err != nil {
			if ln != nil {
				_ = ln.Close()
			}
			return fmt.Errorf("saving MCP settings: %w", err)
		}
	}
	c.status.Error = ""
	if enabled && ln == nil {
		return nil
	}
	c.stop()
	c.status.Address = address
	if !enabled {
		return nil
	}

	ctx, cancel := context.WithCancel(c.ctx)
	srv := &http.Server{
		Handler:           c.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      75 * time.Second,
		IdleTimeout:       60 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	c.server, c.listener, c.cancel = srv, ln, cancel
	c.status.Enabled = true
	c.logger.Printf("WARNING: MCP http://%s/mcp has no authentication; any reachable LAN client can read traffic and administer Fairway", address)
	go func() {
		err := srv.Serve(ln)
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.server == srv {
			c.stop()
			c.status.Error = err.Error()
			c.logger.Printf("MCP stopped: %v", err)
		}
	}()
	return nil
}

// Отменяем долгие запросы и закрываем уже открытые соединения. Явное
// закрытие listener также покрывает выключение до старта горутины Serve.
func (c *Controller) stop() {
	if c.server == nil {
		return
	}
	c.cancel()
	_ = c.server.Close()
	_ = c.listener.Close()
	c.server, c.listener, c.cancel = nil, nil, nil
	c.status.Enabled = false
	c.logger.Print("MCP disabled")
}
