package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/joho/godotenv"
	"github.com/open-policy-agent/opa/v1/rego"
)

type Input struct {
	Subj string `json:"subj"`
	Arn  string `json:"arn"`
}

type allowInfo struct {
	Allow    bool   `json:"allow"`
	Reason   string `json:"reason"`
	Action   string `json:"action"`
	Resource struct {
		Id     string `json:"id"` // it's uuid4 - created in the rego file
		Region string `json:"region"`
		Kind   string `json:"kind"`
		Name   string `json:"name"`
	} `json:"resource"`
	Network struct {
		Iface    string `json:"iface"`
		Vrf_name string `json:"vrf_name"`
		Table_id int    `json:"table_id"`
	} `json:"network"`
	Constraints struct {
		Ttl_seconds int `json:"ttl_seconds"`
		Max_ips     int `json:"max_ips"`
	} `json:"constraints"`
	Details interface{} `json:"details"`
}

func logFatal(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// Getting input data. They are stored in a file with environment variables ".env"
func getInputData() interface{} {

	err := godotenv.Load()
	if err != nil {
		log.Fatal("Error loading .env file:", err)
	}
	input := Input{os.Getenv("SUBJ"), os.Getenv("ARN")}
	log.Println("The environment data is loaded")
	return input
}

// The parseOPA function checks for the presence of an OPA response body
// and converts an alphabetically ordered OPA response
// into an allowOPA structure.
func parseOPA(resOPA rego.ResultSet) []byte {

	if len(resOPA) > 0 && len(resOPA[0].Expressions) > 0 {
		value := resOPA[0].Expressions[0].Value
		log.Printf("Value of OPA response: %v\n", value)
	} else {
		log.Fatal("The result is empty - check the Rego query\n")
	}

	jsonResOPA, err := json.MarshalIndent(resOPA[0].Expressions[0].Value, "", "  ")
	logFatal(err)

	log.Println("jsonResOPA is created")

	// Converting the OPA response to the allowInfo structure
	// and to the JSON format
	var allowInfo allowInfo
	err = json.Unmarshal(jsonResOPA, &allowInfo)
	logFatal(err)

	jsonAllowInfo, err := json.MarshalIndent(allowInfo, "", " ")
	logFatal(err)

	return jsonAllowInfo
}

func main() {
	ctx := context.Background()
	inputData := getInputData()

	// Construct a Rego object that can be prepared or evaluated.
	r := rego.New(
		rego.Load([]string{"./rego/"}, nil),
		rego.Query("data.authz.response"), // response - the returned object from the rego file
		rego.Input(inputData))
	log.Println("The rego object is created")

	// Create a prepared query that can be evaluated.
	query, err := r.PrepareForEval(ctx)
	logFatal(err)
	log.Println("The prepared query is created")

	// Execute the prepared query.
	resOPA, err := query.Eval(ctx)
	logFatal(err)

	allowInfo := parseOPA(resOPA)
	fmt.Printf(string(allowInfo))
}
