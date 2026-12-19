//! The Argonaut command-line interface.
//!
//! The CLI is for local checks. It never accepts a password as an
//! argument. It reads the password from standard input.

// The CLI writes its result to stdout and its errors to stderr.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::{error::Error, io::Read, process::ExitCode};

use argonaut::{
    hashing::{PasswordHasher, PlainPassword, StoredHash},
    server::Server,
};
use clap::{Parser, Subcommand};

/// The command-line arguments.
///
/// The parser derives the flags and the subcommand from the fields.
#[derive(Debug, Parser)]
#[command(
    name = "argonaut",
    version,
    about = "Hash and verify passwords with Argon2id"
)]
struct Cli {
    /// The command to run. The default is serve.
    ///
    /// An absent subcommand selects the server.
    #[command(subcommand)]
    command: Option<Command>,
}

/// The available commands.
///
/// Each value maps to one local task.
#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTP server.
    ///
    /// The server reads its settings from the environment.
    Serve,

    /// Read a password from stdin and print a PHC string.
    ///
    /// The command uses the production hash defaults.
    Hash,

    /// Read a password from stdin and check a PHC string.
    ///
    /// The command prints valid or invalid and sets the exit code.
    Verify {
        /// The stored Argon2id PHC string.
        ///
        /// The value is valid text, but the parser checks it again.
        #[arg(long)]
        hash: String,
    },
}

/// Run the selected command.
///
/// The function returns the process exit code.
#[tokio::main]
async fn main() -> ExitCode {
    // Parse the arguments and choose the command.
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Serve);

    match run(command).await {
        Ok(code) => code,

        Err(error) => {
            eprintln!("argonaut: {error}");

            ExitCode::FAILURE
        }
    }
}

/// Dispatch one command and return its exit code.
///
/// The function dispatches to the server, hash or verify path.
///
/// # Errors
///
/// Return an error if the server, the hash operation or the input fails.
async fn run(command: Command) -> Result<ExitCode, Box<dyn Error>> {
    match command {
        Command::Serve => {
            // Start the server with the environment settings.
            Server::from_environment()?.serve().await?;

            Ok(ExitCode::SUCCESS)
        }

        Command::Hash => {
            // Hash the password and print the PHC text.
            let hasher = local_hasher()?;
            let password = read_password()?;
            let stored = hasher.hash(&password)?;

            println!("{}", stored.as_str());

            Ok(ExitCode::SUCCESS)
        }

        Command::Verify { hash } => {
            let hasher = local_hasher()?;
            let stored = StoredHash::parse(&hash)?;
            let password = read_password()?;
            let outcome = hasher.check(&password).against(&stored)?;

            // The exit code is the result.
            // A wrong password is not an error message.
            if outcome.is_valid() {
                println!("valid");

                Ok(ExitCode::SUCCESS)
            } else {
                println!("invalid");

                Ok(ExitCode::FAILURE)
            }
        }
    }
}

/// Build the local hasher with the production defaults.
///
/// The function builds the hasher from the default target parameters.
///
/// # Errors
///
/// Return an error if the default parameters are not valid.
fn local_hasher() -> Result<PasswordHasher, Box<dyn Error>> {
    // Use the production default parameters.
    let hasher = PasswordHasher::builder().build()?;

    Ok(hasher)
}

/// Read one password from standard input.
///
/// The function removes one trailing newline. It rejects an empty
/// password, because the HTTP API also rejects one.
///
/// # Errors
///
/// Return an error if reading fails or the password is empty.
fn read_password() -> Result<PlainPassword, Box<dyn Error>> {
    // Read all bytes until standard input closes.
    let mut bytes = Vec::new();

    std::io::stdin().read_to_end(&mut bytes)?;

    trim_trailing_newline(&mut bytes);

    if bytes.is_empty() {
        return Err("the password must not be empty".into());
    }

    Ok(PlainPassword::from_bytes(bytes))
}

/// Remove one trailing line ending from the input.
///
/// A shell command usually adds a newline to the password.
fn trim_trailing_newline(bytes: &mut Vec<u8>) {
    // Remove the line ending that a shell adds.
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }

    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
}
