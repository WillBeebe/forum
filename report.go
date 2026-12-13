package forum

const (
	// StatusOK indicates successful verification or discovery with no issues.
	StatusOK = "ok"
	// StatusAttention indicates completed execution with advisory warnings (e.g. skipped expired listings or zero matches).
	StatusAttention = "attention"
	// StatusError indicates a verification failure or execution error.
	StatusError = "error"
)

// Report is the Legatus-compatible agent-report/v1 JSON envelope emitted by the CLI.
type Report struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Result  any    `json:"result"`
}

// NewReport constructs a valid agent-report/v1 Report for forum.
func NewReport(status, summary string, result any) Report {
	return Report{
		Schema:  ReportSchemaV1,
		Project: "forum",
		Status:  status,
		Summary: summary,
		Result:  result,
	}
}
