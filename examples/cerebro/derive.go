package main

import (
	"crypto/ecdsa"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/crypto"
	hdwallet "github.com/miguelmota/go-ethereum-hdwallet"
)

func (o *Operator) handleDerive(args []string) {
	fmt.Println("Enter seed phrase (mnemonic):")
	mnemonic := o.readExtraArg("mnemonic")

	// Trim and clean the mnemonic
	mnemonic = strings.TrimSpace(mnemonic)
	if mnemonic == "" {
		fmt.Println("Error: Mnemonic cannot be empty")
		return
	}

	// Get optional derivation path (default to standard Ethereum path)
	derivationPath := "m/44'/60'/0'/0/0"
	if len(args) > 1 {
		derivationPath = args[1]
	} else {
		fmt.Printf("Using default derivation path: %s\n", derivationPath)
		fmt.Println("(You can specify a custom path as: derive <path>)")
	}

	// Derive the key
	privateKey, address, err := deriveKeyFromMnemonic(mnemonic, derivationPath)
	if err != nil {
		fmt.Printf("Error deriving key: %s\n", err.Error())
		return
	}

	// Display the results
	privateKeyHex := fmt.Sprintf("%x", crypto.FromECDSA(privateKey))
	publicKeyHex := fmt.Sprintf("%x", crypto.FromECDSAPub(&privateKey.PublicKey))

	fmt.Println("\n=== Derived Key Information ===")
	fmt.Printf("Derivation Path: %s\n", derivationPath)
	fmt.Printf("Address:         %s\n", address.Address.Hex())
	fmt.Printf("Private Key:     0x%s\n", privateKeyHex)
	fmt.Printf("Public Key:      0x%s\n", publicKeyHex)
	fmt.Println("\n⚠️  WARNING: Keep your private key secure! Never share it with anyone.")
}

// deriveKeyFromMnemonic derives an Ethereum private key from a BIP39 mnemonic
func deriveKeyFromMnemonic(mnemonic, derivationPath string) (*ecdsa.PrivateKey, accounts.Account, error) {
	wallet, err := hdwallet.NewFromMnemonic(mnemonic)
	if err != nil {
		return nil, accounts.Account{}, fmt.Errorf("failed to create wallet from mnemonic: %w", err)
	}

	path, err := accounts.ParseDerivationPath(derivationPath)
	if err != nil {
		return nil, accounts.Account{}, fmt.Errorf("failed to parse derivation path: %w", err)
	}

	account, err := wallet.Derive(path, false)
	if err != nil {
		return nil, accounts.Account{}, fmt.Errorf("failed to derive account: %w", err)
	}

	privateKey, err := wallet.PrivateKey(account)
	if err != nil {
		return nil, accounts.Account{}, fmt.Errorf("failed to get private key: %w", err)
	}

	return privateKey, account, nil
}
