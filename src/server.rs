//! The HTTP server and its startup path.
//!
//! The server builds the router, binds to all interfaces and stops on
//! SIGTERM. Cloud Run sends SIGTERM before it stops an instance.

mod app;
mod handlers;
mod logging;

use std::{io, net::SocketAddr};

use axum::Router;
use thiserror::Error;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use crate::{
    hashing::{HashError, PasswordHasher},
    settings::{Settings, SettingsError},
};

/// The running server configuration.
///
/// Create the value with `from_environment`, then call `serve`.
#[derive(Debug)]
pub struct Server {
    /// The settings for this instance.
    ///
    /// The server reads every limit and port from this value.
    settings: Settings,

    /// An optional hasher that replaces the settings-based hasher.
    ///
    /// A none value lets the server build the hasher from settings.
    hasher: Option<PasswordHasher>,
}

impl Server {
    /// Load the settings from the environment.
    ///
    /// The function reads the process environment once.
    ///
    /// # Errors
    ///
    /// Return an error if a setting is missing or not valid.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use argonaut::server::Server;
    ///
    /// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// Server::from_environment()?.serve().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn from_environment() -> Result<Self, ServerError> {
        // Read the checked settings, then build the server value.
        let settings = Settings::from_environment()?;

        Ok(Self::from_settings(settings))
    }

    /// Create a server from checked settings.
    ///
    /// Use this method in tests and in embedded callers.
    #[must_use]
    pub const fn from_settings(settings: Settings) -> Self {
        // Store the settings and defer the hasher build.
        Self {
            settings,
            hasher: None,
        }
    }

    /// Replace the hasher that comes from the settings.
    ///
    /// The server uses the new hasher for every request.
    #[must_use]
    pub fn with_hasher(mut self, hasher: PasswordHasher) -> Self {
        // Replace the optional hasher and return the server.
        self.hasher = Some(hasher);

        self
    }

    /// Build the router without binding a socket.
    ///
    /// Use this method with `tower` tests and with other servers.
    ///
    /// # Errors
    ///
    /// Return an error if the settings cannot build a hasher.
    pub fn into_router(self) -> Result<Router, ServerError> {
        // Use the supplied hasher, or build one from the settings.
        let hasher = match self.hasher {
            Some(hasher) => hasher,

            None => build_hasher(&self.settings)?,
        };

        Ok(app::build_router(&self.settings, hasher))
    }

    /// Bind the socket and serve requests until a stop signal.
    ///
    /// The server logs a startup line after it binds.
    ///
    /// # Errors
    ///
    /// Return an error if the socket cannot bind or the server stops
    /// with an error.
    pub async fn serve(self) -> Result<(), ServerError> {
        // Start JSON logs on stdout before the first request arrives.
        init_logging(self.settings.log_filter())?;

        // Read the port before the server takes ownership of the settings.
        let port = self.settings.port();
        let router = self.into_router()?;

        // Listen on all interfaces, as Cloud Run requires.
        let address = SocketAddr::from(([0, 0, 0, 0], port));
        let listener = TcpListener::bind(address)
            .await
            .map_err(|source| ServerError::Bind { address, source })?;

        tracing::info!(port, "server listening");

        // Stop on SIGTERM or Ctrl-C, and drain active requests.
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(ServerError::Serve)
    }
}

/// The error type for server startup and serving.
///
/// Each variant keeps the cause for the startup log.
#[derive(Debug, Error)]
pub enum ServerError {
    /// The settings are not valid.
    ///
    /// The error carries the original `SettingsError`.
    #[error(transparent)]
    Settings(#[from] SettingsError),

    /// The hasher parameters are not valid.
    ///
    /// The error carries the original `HashError`.
    #[error(transparent)]
    Hash(#[from] HashError),

    /// The socket cannot bind to the address.
    ///
    /// The error keeps the address and the system cause.
    #[error("the server could not bind to {address}")]
    Bind {
        /// The address that failed.
        ///
        /// The server tried to bind this socket address.
        address: SocketAddr,

        /// The operating system error.
        ///
        /// The bind call produced this system error.
        #[source]
        source: io::Error,
    },

    /// The server stopped with an operating system error.
    ///
    /// The error wraps the cause from `axum::serve`.
    #[error("the server stopped with an error")]
    Serve(#[source] io::Error),

    /// The logging setup failed.
    ///
    /// A bad filter or a second subscriber causes this error.
    #[error("the logging setup failed")]
    Logging,
}

/// Start the JSON tracing subscriber on stdout.
///
/// The function installs one JSON subscriber for stdout.
///
/// # Errors
///
/// Return an error if the filter is not valid or a subscriber is set.
fn init_logging(filter_text: &str) -> Result<(), ServerError> {
    // Parse the filter text from the environment.
    let filter =
        EnvFilter::try_new(filter_text).map_err(|_| ServerError::Logging)?;

    // Install one JSON subscriber that writes to stdout.
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_writer(io::stdout)
        .try_init()
        .map_err(|_| ServerError::Logging)
}

/// Build the production hasher from the settings.
///
/// The function copies the target parameters from the settings.
///
/// # Errors
///
/// Return an error if a parameter is weak or not valid.
fn build_hasher(settings: &Settings) -> Result<PasswordHasher, HashError> {
    // Pass the settings values into the fluent builder.
    PasswordHasher::builder()
        .memory_kib(settings.memory_kib())
        .iterations(settings.iterations())
        .parallelism(settings.parallelism())
        .build()
}

/// Wait for SIGTERM or Ctrl-C.
///
/// The function returns after the first signal. The function logs a
/// signal setup failure, and the other signal stops the server.
async fn shutdown_signal() {
    // Listen for Ctrl-C on every platform.
    let interrupt = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %error, "cannot listen for Ctrl-C");
        }
    };

    // Listen for SIGTERM on Unix, which Cloud Run sends.
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        ) {
            Ok(mut signal) => {
                signal.recv().await;
            }

            Err(error) => {
                tracing::error!(error = %error, "cannot listen for SIGTERM");
            }
        }
    };

    // Other platforms have no SIGTERM signal.
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    // Stop on the first signal.
    tokio::select! {
        () = interrupt => {}

        () = terminate => {}
    }

    tracing::info!("shutdown signal received");
}
