// Command check reads a live Inno ID's discovery and prints the sign-in URL.
package main

import (
	"context"
	"fmt"
	"os"

	innoid "github.com/Inno-Mart/id-sdk-go"
)

func main() {
	c, err := innoid.New(context.Background(), innoid.Config{Issuer: os.Args[1], ClientID: os.Args[2], RedirectURL: os.Args[3]})
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	u, _ := c.AuthURL()
	fmt.Println(u)
	fmt.Println(c.LogoutURL("", "", ""))
}
