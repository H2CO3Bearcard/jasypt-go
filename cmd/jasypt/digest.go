package main

import (
	"fmt"
	"os"

	jasypt "jasypt-go/pkg/jasypt"

	"github.com/spf13/cobra"
)

func digestCmd() *cobra.Command {
	var (
		input         string
		algorithm     string
		iterations    int
		saltSizeBytes int
		outputType    string
	)

	cmd := &cobra.Command{
		Use:   "digest",
		Short: "Compute a message digest",
		Long:  "Compute a message digest (hash), compatible with Java jasypt.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if input == "" {
				return fmt.Errorf("--input is required")
			}

			d := jasypt.NewStandardStringDigester()
			d.SetAlgorithm(algorithm)
			d.SetIterations(iterations)
			d.SetSaltSizeBytes(saltSizeBytes)

			if outputType != "" {
				d.SetStringOutputType(outputType)
			}

			result, err := d.Digest(input)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Digest failed: %v\n", err)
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

	cmd.Flags().StringVar(&input, "input", "", "The input string to digest")
	cmd.Flags().StringVar(&algorithm, "algorithm", "MD5", "The digest algorithm to use")
	cmd.Flags().IntVar(&iterations, "iterations", 1000, "Number of hash iterations")
	cmd.Flags().IntVar(&saltSizeBytes, "saltSizeBytes", 8, "Salt size in bytes")
	cmd.Flags().StringVar(&outputType, "stringOutputType", "base64", "Output type: base64 or hexadecimal")

	return cmd
}
