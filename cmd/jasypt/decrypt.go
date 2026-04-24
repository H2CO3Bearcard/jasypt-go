package main

import (
	"fmt"
	"os"

	jasypt "jasypt-go/pkg/jasypt"

	"github.com/spf13/cobra"
)

func decryptCmd() *cobra.Command {
	var (
		input       string
		password    string
		algorithm   string
		iterations  int
		ivGenerator string
		outputType  string
	)

	cmd := &cobra.Command{
		Use:   "decrypt",
		Short: "Decrypt a string using PBE",
		Long:  "Decrypt a string using Password-Based Encryption, compatible with Java jasypt.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if input == "" || password == "" {
				return fmt.Errorf("both --input and --password are required")
			}

			enc := jasypt.NewStandardPBEStringEncryptor()
			enc.SetAlgorithm(algorithm)
			enc.SetPassword(password)
			enc.SetKeyObtentionIterations(iterations)

			if ivGenerator == "org.jasypt.iv.RandomIvGenerator" || ivGenerator == "random" {
				enc.SetIvGenerator(&jasypt.RandomIvGenerator{})
			}

			if outputType != "" {
				enc.SetStringOutputType(outputType)
			}

			result, err := enc.Decrypt(input)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Decryption failed: %v\n", err)
				os.Exit(1)
			}

			fmt.Println()
			fmt.Println("----OUTPUT----------------------")
			fmt.Println()
			fmt.Println(result)
			fmt.Println()
			return nil
		},
	}

	cmd.Flags().StringVar(&input, "input", "", "The encrypted string to decrypt")
	cmd.Flags().StringVar(&password, "password", "", "The password for decryption")
	cmd.Flags().StringVar(&algorithm, "algorithm", "PBEWithMD5AndDES", "The PBE algorithm to use")
	cmd.Flags().IntVar(&iterations, "keyObtentionIterations", 1000, "Number of key obtention iterations")
	cmd.Flags().StringVar(&ivGenerator, "ivGeneratorClassName", "", "IV generator class name (use 'random' or 'org.jasypt.iv.RandomIvGenerator')")
	cmd.Flags().StringVar(&outputType, "stringOutputType", "base64", "Output type: base64 or hexadecimal")

	return cmd
}
