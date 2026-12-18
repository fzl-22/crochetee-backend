package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"crochetee/backend/internal/config"
	crochetmodule "crochetee/backend/internal/modules/crochet"
	"crochetee/backend/internal/modules/system"
	usermodule "crochetee/backend/internal/modules/user"
	"crochetee/backend/internal/platform/database"
	"crochetee/backend/internal/platform/httpserver"
	"crochetee/backend/internal/platform/observability"
	"crochetee/backend/internal/platform/security"
	"crochetee/backend/migrations"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load configuration: %v\n", err)
		os.Exit(1)
	}
	os.Exit(run(ctx, cancel, cfg))
}

func run(ctx context.Context, cancel context.CancelFunc, cfg config.Config) int {
	var (
		logger      *slog.Logger
		closeLogger observability.CloseFunc
	)
	defer func() {
		if closeLogger == nil {
			return
		}
		if err := closeLogger(); err != nil && logger != nil {
			logger.Error("logger cleanup error", slog.Any("error", err))
		}
	}()

	otlpHeaders, headersErr := cfg.OTLPHeadersMap()

	var (
		telemetry *observability.Telemetry
		otelErr   error
	)
	if headersErr != nil {
		otelErr = headersErr
	} else {
		telemetry, otelErr = observability.InitTelemetry(ctx, observability.TelemetryConfig{
			ServiceName:          cfg.OTELServiceName,
			Env:                  cfg.Env,
			Hostname:             cfg.Hostname,
			Endpoint:             cfg.OTELExporterOTLPEndpoint,
			Headers:              otlpHeaders,
			LogForwardingEnabled: cfg.OTELLogForwardingEnabled,
			MetricsTemporality:   cfg.EffectiveOTELMetricsTemporality(),
		})
	}

	otelShutdownDone := false
	defer func() {
		if otelShutdownDone || telemetry == nil {
			return
		}
		flushCtx, flushCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer flushCancel()
		if err := telemetry.Shutdown(flushCtx); err != nil && logger != nil {
			logger.Error("opentelemetry cleanup error", slog.Any("error", err))
		}
	}()

	var err error
	logger, closeLogger, err = observability.NewLogger(observability.LoggerConfig{
		LogFile:    cfg.LogFile,
		Env:        cfg.Env,
		Level:      cfg.LogLevel,
		Hostname:   cfg.Hostname,
		OTelLogger: telemetry.LogLogger(),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to initialize logger: %v\n", err)
		return 1
	}
	if otelErr != nil {
		logger.Error("failed to initialize opentelemetry", slog.Any("error", otelErr))
		return 1
	}

	db, closeDB, err := database.NewPostgresDB(ctx, database.Config{
		DSN:             cfg.DatabaseURL(),
		SSLEnabled:      cfg.DBSSLEnabled,
		MaxOpenConns:    cfg.DBMaxOpenConns,
		MaxIdleConns:    cfg.DBMaxIdleConns,
		ConnMaxLifetime: cfg.DBConnMaxLifetime,
	})
	if err != nil {
		logger.Error("failed to connect to postgres", slog.Any("error", err))
		return 1
	}
	defer func() {
		if err := closeDB(); err != nil {
			logger.Error("database cleanup error", slog.Any("error", err))
		}
	}()

	if cfg.AutoMigrate {
		if err := database.RunMigrations(ctx, db, migrations.FS, logger); err != nil {
			logger.Error("failed to run database migrations", slog.Any("error", err))
			return 1
		}
	}

	passwordHasher := security.NewBcryptHasher()
	userMod, err := usermodule.NewModuleWithEmailConfig(db, passwordHasher, logger, usermodule.EmailConfig{
		FrontendURL:  cfg.FrontendURL,
		SMTPHost:     cfg.SMTPHost,
		SMTPPort:     cfg.SMTPPort,
		SMTPUser:     cfg.SMTPUser,
		SMTPPassword: cfg.SMTPPassword,
		SMTPFrom:     cfg.SMTPFrom,
		JWTSecret:    cfg.JWTSecret,
		CookieDomain: cfg.CookieDomain,
		CookieSecure: cfg.EffectiveCookieSecure(),
	})
	if err != nil {
		logger.Error("failed to initialize user module", slog.Any("error", err))
		return 1
	}
	systemMod := system.NewModule(
		cfg.Env,
		cancel,
		userMod.AuthMiddleware,
		func(pingCtx context.Context) error {
			return database.Ping(pingCtx, db)
		},
	)
	crochetMod := crochetmodule.NewModule(db, userMod.AuthMiddleware, logger, userMod.RequireVerifiedMiddleware)

	srv := httpserver.New(httpserver.ServerConfig{
		Port:           cfg.Port,
		Logger:         logger,
		AllowedOrigins: cfg.EffectiveCORSAllowedOrigins(),
		TrustProxy:     cfg.TrustProxy,
		ProxyHeader:    cfg.ProxyHeader,
		TrustedProxies: cfg.EffectiveTrustedProxies(),
		EnableHSTS:     cfg.Env == "production" || cfg.Env == "staging",
		Modules: []httpserver.RouteRegistrar{
			systemMod,
			userMod,
			crochetMod,
		},
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Start()
	}()

	select {
	case err := <-errCh:
		if err != nil {
			logger.Error("server error", slog.Any("error", err))
			return 1
		}
		return 0
	case <-ctx.Done():
		cancel()
		systemMod.MarkShuttingDown()
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer shutdownCancel()

	logger.Info("Crochetee is shutting down",
		slog.Duration("drain_delay", cfg.ShutdownDrainDelay),
		slog.Duration("shutdown_timeout", cfg.ShutdownTimeout),
	)

	if cfg.ShutdownDrainDelay > 0 {
		drainTimer := time.NewTimer(cfg.ShutdownDrainDelay)
		select {
		case <-drainTimer.C:
		case <-shutdownCtx.Done():
			drainTimer.Stop()
		}
	}

	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("failed to shutdown server", slog.Any("error", err))
		return 1
	}

	if err := <-errCh; err != nil {
		logger.Error("server error", slog.Any("error", err))
		return 1
	}

	if telemetry != nil {
		otelShutdownDone = true
		if err := telemetry.Shutdown(shutdownCtx); err != nil {
			logger.Error("failed to flush opentelemetry providers", slog.Any("error", err))
		}
	}

	return 0
}
