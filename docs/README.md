# CryptoAir – Project Report

## Project Overview
CryptoAir (CryptoPassport) is a privacy-aware digital passport and airport e-Gate authentication system designed to secure passenger identity verification and airport boarding procedures.

The project combines cryptographic authentication techniques with a web-based prototype to protect passport authenticity, passenger identity, and boarding pass integrity.

## Project Objectives
- Prevent passport forgery and unauthorized modifications.
- Verify passenger ownership without revealing secret credentials.
- Authenticate genuine airport terminals.
- Prevent replay attacks and session reuse.
- Secure boarding pass issuance and verification.

## System Modules
The system consists of four interconnected modules:

- **Government Module:** Issues and revokes digital passports using RSA-PSS digital signatures.
- **Citizen Module:** Proves passport ownership using Schnorr Zero-Knowledge Proofs.
- **Airport Module:** Authenticates terminals, manages clearance requests, and issues digitally signed boarding passes.
- **Booking Portal:** Handles flight bookings, clearance requests, user roles, and audit logs.

## Cryptographic Techniques
- RSA-2048-PSS with SHA-256 for passport authenticity.
- Schnorr Zero-Knowledge Proof (ZKP) for passenger authentication.
- ElGamal Digital Signatures for terminal authentication and boarding pass verification.
- SHA-256 for hashing and data integrity.
- Euclidean Algorithms for modular arithmetic operations.

## Security Analysis
The project evaluates eight security requirements:
- Message Authentication
- Privacy Preservation
- Traceability
- Identity Anonymity
- Unlinkability
- Impersonation Resistance
- Modification Resistance
- Replay Resistance

It also examines different attack scenarios, security limitations, and possible improvements.

## OMNeT++ Simulation
The project includes an additional discrete-event network simulation using OMNeT++ (CryptoAirSim v3), modeling the authentication protocol, message exchange, session states, and attack scenarios.

## Technologies Used
- Python
- C++
- OMNeT++
- SQLite
- HTML, CSS, JavaScript
- Cryptography Library

## Project Documentation
The complete project report provides detailed explanations of the system architecture, cryptographic algorithms, protocol steps, mathematical examples, security analysis, performance evaluation, and future improvements.

## Limitations and Future Improvements
The report identifies prototype limitations and recommends stronger terminal signature parameters, TLS protection, improved key management, persistent session handling, and enhanced privacy mechanisms.

## Disclaimer
This project is an academic prototype developed for educational and cryptographic evaluation purposes. It is not intended for direct deployment in real airport infrastructure.
