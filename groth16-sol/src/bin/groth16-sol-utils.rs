use std::io::BufReader;
use std::{fs::File, path::PathBuf, process::ExitCode};

use ark_bls12_381::Bls12_381;
use ark_ff::Zero;
use circom_types::groth16::{Proof, PublicInput, VerificationKey};
use clap::{Args, Parser, Subcommand};
use eyre::Context;
use taceo_groth16_sol::askama::Template;
use taceo_groth16_sol::{SolidityVerifierConfig, SolidityVerifierContext};

/// Utility tools for creating and interacting with Solidity verifier contracts for BLS12-381 Groth16 proofs. This CLI can extract a Solidity verifier from a verification key (based on the Groth16 implementation in gnark) and generate parameters for calling the verifier contract.
#[derive(Debug, Parser)]
#[command(version, about, long_about = None)]
struct Config {
    #[clap(subcommand)]
    subcommand: SubCommand,
}

#[derive(Debug, Subcommand)]
enum SubCommand {
    GenerateCall(GenerateCallConfig),
    ExtractVerifier(ExtractVerifierConfig),
}

#[derive(Debug, Default, Args)]
struct GenerateCallConfig {
    /// Path to Circom proof.
    #[clap(long)]
    pub proof: PathBuf,
    /// Path to Circom public inputs.
    #[clap(long)]
    pub public: PathBuf,
    /// Location of the output file. Write to stdout if omitted.
    #[clap(short, long)]
    pub output: Option<PathBuf>,
    /// Decode the proof in Bellman format, instead of Circom.
    #[clap(short, long)]
    pub bellman: bool,
}

#[derive(Debug, Default, Args)]
struct ExtractVerifierConfig {
    /// Path to Circom verification key.
    #[clap(short, long)]
    pub vk: PathBuf,
    /// Output of the Solidity file. Write to stdout if omitted.
    #[clap(short, long)]
    pub output: Option<PathBuf>,
    /// The pragma version of the Solidity contract.
    #[clap(long, default_value = "^0.8.0")]
    pub pragma_version: String,
    /// Decode the vk in Bellman format, instead of Circom.
    #[clap(short, long)]
    pub bellman: bool,
}

fn generate_call(config: GenerateCallConfig) -> eyre::Result<ExitCode> {
    let GenerateCallConfig {
        proof,
        public,
        output,
        bellman,
    } = config;

    let proof_file = BufReader::new(File::open(proof).context("while opening input file")?);
    let proof = if bellman {
        taceo_groth16_sol::read_bellman_proof(proof_file)
            .context("while parsing bellman groth16 proof")?
    } else {
        let proof: Proof<Bls12_381> =
            serde_json::from_reader(proof_file).context("while parsing circom groth16 proof")?;
        proof.into()
    };

    let public_input: PublicInput<ark_bls12_381::Fr> =
        serde_json::from_reader(File::open(public)?)?;

    let pub_ins = public_input
        .0
        .into_iter()
        .map(|x| {
            if x.is_zero() {
                "0".to_owned()
            } else {
                x.to_string()
            }
        })
        .collect::<Vec<String>>()
        .join(",");

    let proof = taceo_groth16_sol::prepare_uncompressed_proof(&proof)
        .into_iter()
        .map(|x| x.to_string())
        .collect::<Vec<String>>()
        .join(",");
    let result = format!("[{proof}],[{pub_ins}]");
    if let Some(output) = output {
        std::fs::write(output, result)?;
    } else {
        println!("{result}");
    }
    Ok(ExitCode::SUCCESS)
}

fn extract_verifier(config: ExtractVerifierConfig) -> eyre::Result<ExitCode> {
    let ExtractVerifierConfig {
        vk,
        output,
        pragma_version,
        bellman,
    } = config;

    let vk_file = BufReader::new(File::open(vk).context("while opening input file")?);
    let vk = if bellman {
        taceo_groth16_sol::read_bellman_vk(vk_file)
            .context("while parsing bellman verification-key")?
    } else {
        VerificationKey::<Bls12_381>::from_reader(vk_file)
            .context("while parsing circom verification-key")?
            .into()
    };

    let contract = SolidityVerifierContext {
        vk,
        config: SolidityVerifierConfig { pragma_version },
    };
    let rendered = contract.render().unwrap();
    if let Some(output) = output {
        std::fs::write(output, rendered).context("while writing output")?;
    } else {
        println!("{rendered}")
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> eyre::Result<ExitCode> {
    let config = Config::parse();
    match config.subcommand {
        SubCommand::GenerateCall(config) => generate_call(config),
        SubCommand::ExtractVerifier(config) => extract_verifier(config),
    }
}
