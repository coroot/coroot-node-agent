package l7

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestIsLongPoll(t *testing.T) {
	for _, c := range []struct {
		path, class string
		want        bool
	}{
		{"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue", "", true},
		{"/temporal.api.workflowservice.v1.WorkflowService/PollActivityTaskQueue", "", true},
		{"/temporal.api.workflowservice.v1.WorkflowService/PollNexusTaskQueue", "", true},
		{"/temporal.server.api.matchingservice.v1.MatchingService/PollWorkflowTaskQueue", "", true},
		{"/temporal.server.api.matchingservice.v1.MatchingService/PollActivityTaskQueue", "", true},
		{"/temporal.server.api.matchingservice.v1.MatchingService/PollNexusTaskQueue", "", true},
		{"/temporal.server.api.matchingservice.v1.MatchingService/GetTaskQueueUserData", "", true},
		{"/temporal.server.api.historyservice.v1.HistoryService/PollMutableState", "", true},
		{"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue?x=1", "", true},
		{"/temporal.api.workflowservice.v1.WorkflowService/RespondWorkflowTaskCompleted", "", false},
		{"/temporal.api.workflowservice.v1.WorkflowService/StartWorkflowExecution", "", false},
		{"/temporal.server.api.matchingservice.v1.MatchingService/AddWorkflowTask", "", false},
		{"/temporal.server.api.matchingservice.v1.MatchingService/QueryWorkflow", "", false},
		{"/other.WorkflowService/PollWorkflowTaskQueue", "", false}, // exact paths only
		{"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueueX", "", false},
		{"/events", "long-poll", true},
		{"/events", "Long-Poll", true},
		{"/events", " LONG-POLL ", true},
		{"/events", "long-polling", false},
		{"/events", "batch", false},
		{"/events", "", false},
		{"", "", false},
	} {
		assert.Equal(t, c.want, IsLongPoll(c.path, c.class), "%s %q", c.path, c.class)
	}
}

func TestHttpRequestClass(t *testing.T) {
	for _, c := range []struct {
		payload, want string
	}{
		{"GET /events HTTP/1.1\r\nHost: h\r\nX-Request-Class: long-poll\r\n\r\n", "long-poll"},
		{"GET /events HTTP/1.1\r\nhost: h\r\nx-request-class:Long-Poll\r\nAccept: */*\r\n\r\n", "Long-Poll"},
		{"GET /events HTTP/1.1\r\nX-REQUEST-CLASS:  long-poll  \r\n", "long-poll"}, // truncated after the header
		{"POST /events HTTP/1.1\r\nHost: h\r\n\r\nx-request-class: long-poll", ""}, // in the body
		{"GET /events HTTP/1.1\r\nX-Request-Classes: long-poll\r\n\r\n", ""},
		{"GET /x-request-class: long-poll HTTP/1.1\r\n\r\n", ""}, // in the request line
		{"GET /events HTTP/1.1\r\nHost: h\r\n\r\n", ""},
		{"", ""},
	} {
		assert.Equal(t, c.want, HttpRequestClass([]byte(c.payload)), "%q", c.payload)
	}
}

func TestHttp2RequestClass(t *testing.T) {
	headers := func(fields ...string) []byte {
		var block bytes.Buffer
		enc := hpack.NewEncoder(&block)
		for i := 0; i < len(fields); i += 2 {
			require.NoError(t, enc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]}))
		}
		var frame bytes.Buffer
		require.NoError(t, http2.NewFramer(&frame, nil).WriteHeaders(http2.HeadersFrameParam{
			StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true,
		}))
		return frame.Bytes()
	}
	for _, class := range []string{"long-poll", ""} {
		p := NewHttp2Parser()
		client := headers(":method", "POST", ":scheme", "http", ":path", "/svc/Wait", "x-request-class", class)
		assert.Empty(t, p.Parse(MethodHttp2ClientFrames, client, 1))
		reqs := p.Parse(MethodHttp2ServerFrames, headers(":status", "200", "grpc-status", "0"), 2)
		require.Len(t, reqs, 1)
		assert.Equal(t, "/svc/Wait", reqs[0].Path)
		assert.Equal(t, class, reqs[0].Class)
		assert.Equal(t, class != "", IsLongPoll(reqs[0].Path, reqs[0].Class))
	}
}
