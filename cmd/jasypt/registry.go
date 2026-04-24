package main

import (
	"fmt"
	"sort"

	jasypt "jasypt-go/pkg/jasypt"

	"github.com/spf13/cobra"
)

func listAlgorithmsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list-algorithms",
		Short: "List all supported algorithms",
		Long:  "List all supported PBE encryption algorithms and digest algorithms.",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Println()

			pbeAlgs := jasypt.ListPBEAlgorithms()
			sort.Strings(pbeAlgs)
			fmt.Println("PBE ALGORITHMS:")
			for _, alg := range pbeAlgs {
				fmt.Printf("  %s\n", alg)
			}

			fmt.Println()
			fmt.Println("DIGEST ALGORITHMS:")
			for _, alg := range jasypt.DigestAlgorithms {
				fmt.Printf("  %s\n", alg)
			}
			fmt.Println()
		},
	}
}
