package collect

import (
	"strings"
	"testing"
)

func TestReadPostfixQueue(t *testing.T) {
	input := `{"queue_name":"active","queue_id":"AA","sender":"local@example.test"}
{"queue_name":"deferred","queue_id":"AB","recipients":[{"address":"local@example.test"}]}
{"queue_name":"deferred","queue_id":"AA"}
{"queue_name":"hold","queue_id":"AC"}
`
	counts, err := readPostfixQueue(strings.NewReader(input))
	if err != nil || counts != (MailQueueCounts{Active: 1, Deferred: 1}) {
		t.Fatalf("counts = %+v, error = %v", counts, err)
	}
	if _, err := readPostfixQueue(strings.NewReader(input + `{"queue_name":"active"}`)); err == nil {
		t.Fatal("truncated or malformed entry must invalidate the sample")
	}
}
