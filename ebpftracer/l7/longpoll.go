package l7

import (
	"bytes"
	"strings"
)

const (
	requestClassHeader   = "x-request-class"
	requestClassLongPoll = "long-poll"
)

// Long polls wait for an event by design, so their duration is not latency.
var longPollPaths = map[string]bool{
	// Temporal: Polling: PollingAlways in temporalio/temporal common/api/metadata.go
	"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowTaskQueue":             true,
	"/temporal.api.workflowservice.v1.WorkflowService/PollActivityTaskQueue":             true,
	"/temporal.api.workflowservice.v1.WorkflowService/PollNexusTaskQueue":                true,
	"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowExecutionUpdate":       true,
	"/temporal.api.workflowservice.v1.WorkflowService/PollActivityExecution":             true,
	"/temporal.api.workflowservice.v1.WorkflowService/PollNexusOperationExecution":       true,
	"/temporal.api.workflowservice.v1.WorkflowService/PollWorkflowExecutionTimeSkipping": true,
	// Temporal: Poll* RPCs with API_CATEGORY_LONG_POLL in temporalio/temporal proto/internal/.../{matching,history}service/v1/service.proto
	"/temporal.server.api.matchingservice.v1.MatchingService/PollWorkflowTaskQueue":           true,
	"/temporal.server.api.matchingservice.v1.MatchingService/PollActivityTaskQueue":           true,
	"/temporal.server.api.matchingservice.v1.MatchingService/PollNexusTaskQueue":              true,
	"/temporal.server.api.historyservice.v1.HistoryService/PollMutableState":                  true,
	"/temporal.server.api.historyservice.v1.HistoryService/PollWorkflowExecutionUpdate":       true,
	"/temporal.server.api.historyservice.v1.HistoryService/PollWorkflowExecutionTimeSkipping": true,
	// Temporal: long polls after the first fetch (wait_new_data, wait): service/matching/user_data_manager.go, common/nexus/endpoint_registry.go
	"/temporal.server.api.matchingservice.v1.MatchingService/GetTaskQueueUserData": true,
	"/temporal.server.api.matchingservice.v1.MatchingService/ListNexusEndpoints":   true,
}

// IsLongPoll reports whether a request is a long poll: a well-known long-poll path or the opt-in "x-request-class: long-poll" header.
func IsLongPoll(path, class string) bool {
	if strings.EqualFold(strings.TrimSpace(class), requestClassLongPoll) {
		return true
	}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return longPollPaths[path]
}

// HttpRequestClass returns the value of the x-request-class header of an HTTP/1 request.
func HttpRequestClass(payload []byte) string {
	headers, _, _ := bytes.Cut(payload, []byte("\r\n\r\n"))
	_, headers, _ = bytes.Cut(headers, []byte("\r\n")) // request line
	for len(headers) > 0 {
		var line []byte
		line, headers, _ = bytes.Cut(headers, []byte("\r\n"))
		name, value, ok := bytes.Cut(line, []byte{':'})
		if ok && strings.EqualFold(string(bytes.TrimSpace(name)), requestClassHeader) {
			return string(bytes.TrimSpace(value))
		}
	}
	return ""
}
