package httpserver

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"

	"crochetee/backend/internal/platform/httpserver/middleware"
	"crochetee/backend/internal/platform/observability"
)

// RouteRegistrar is implemented by each feature module to register its HTTP routes.
type RouteRegistrar interface {
	RegisterRoutes(app *fiber.App)
}

type ServerConfig struct {
	Port           int
	Logger         *slog.Logger
	Modules        []RouteRegistrar
	AllowedOrigins []string
	TrustProxy     bool
	ProxyHeader    string
	TrustedProxies []string
	EnableHSTS     bool
}

type Server struct {
	app    *fiber.App
	port   int
	logger *slog.Logger
}

func New(cfg ServerConfig) *Server {
	proxyHeader := cfg.ProxyHeader
	if cfg.TrustProxy && proxyHeader == "" {
		proxyHeader = fiber.HeaderXForwardedFor
	}

	app := fiber.New(fiber.Config{
		ReadTimeout:  60 * time.Second,
		ErrorHandler: middleware.GlobalErrorHandler,
		TrustProxy:   cfg.TrustProxy,
		ProxyHeader:  proxyHeader,
		TrustProxyConfig: fiber.TrustProxyConfig{
			Loopback:  true,
			Private:   true,
			LinkLocal: true,
			Proxies:   cfg.TrustedProxies,
		},
	})

	allowedOrigins := cfg.AllowedOrigins
	if len(allowedOrigins) == 0 {
		allowedOrigins = []string{"http://localhost:5173", "https://crochetee.ahmadfaisal.dev"}
	}

	app.Use(cors.New(cors.Config{
		AllowOrigins:     allowedOrigins,
		AllowCredentials: true,
		AllowHeaders:     []string{"Origin", "Content-Type", "Accept", "Authorization"},
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
	}))

	app.Use(markProbeContext())
	// Registered before RequestID and RequestLogger so the active OpenTelemetry
	// server span is in c.Context() when RequestID attaches request_id and when
	// RequestLogger emits its access log (Logs in Context via trace_id/span_id).
	// Health/readiness probes are skipped so they don't skew APM metrics or burn
	// telemetry ingest quota.
	app.Use(middleware.OTel())
	app.Use(middleware.RequestID())
	app.Use(middleware.RequestLogger(cfg.Logger))
	app.Use(middleware.SecurityHeaders(cfg.EnableHSTS))
	app.Use(middleware.OriginCSRFGuard(allowedOrigins))

	for _, mod := range cfg.Modules {
		mod.RegisterRoutes(app)
	}

	return &Server{
		app:    app,
		port:   cfg.Port,
		logger: cfg.Logger,
	}
}

func markProbeContext() fiber.Handler {
	return func(c fiber.Ctx) error {
		if middleware.IsProbePath(c.Path()) {
			c.SetContext(observability.WithSkipOTelLog(c.Context()))
		}
		return c.Next()
	}
}

func (s *Server) App() *fiber.App {
	return s.app
}

func (s *Server) Start() error {
	return s.app.Listen(fmt.Sprintf(":%d", s.port), fiber.ListenConfig{
		DisableStartupMessage: true,
		ListenerNetwork:       fiber.NetworkTCP,
		ListenerAddrFunc: func(addr net.Addr) {
			if tcpAddr, ok := addr.(*net.TCPAddr); ok {
				s.logger.Info("Crochetee server listening", slog.Int("port", tcpAddr.Port))
			}
		},
	})
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.app.ShutdownWithContext(ctx)
}
