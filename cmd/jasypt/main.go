package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "jasypt",
		Short: "jasypt-go: Go implementation of Java jasypt encryption library",
		Long:  "A Go implementation of Java jasypt 1.9.3, fully compatible for cross-platform encryption/decryption.",
	}

	rootCmd.AddCommand(encryptCmd())
	rootCmd.AddCommand(decryptCmd())
	rootCmd.AddCommand(digestCmd())
	rootCmd.AddCommand(listAlgorithmsCmd())

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
