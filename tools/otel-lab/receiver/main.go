// Minimal OTLP/HTTP trace receiver for the lab: accepts POST /v1/traces (protobuf) and appends
// each request as one JSON line, encoded with the OpenTelemetry Collector's own pdata
// ptrace.JSONMarshaler (the encoder the Collector's file exporter uses). This program is ours,
// not the Collector; it exists so the lab needs no Collector binary. Lab only.
package main

import (
	"io"
	"net/http"
	"os"
	"sync"

	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
)

func main() {
	out, err := os.OpenFile(os.Args[2], os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		panic(err)
	}
	var mu sync.Mutex
	m := &ptrace.JSONMarshaler{}
	http.HandleFunc("/v1/traces", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req := ptraceotlp.NewExportRequest()
		if err := req.UnmarshalProto(body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		js, err := m.MarshalTraces(req.Traces())
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		mu.Lock()
		out.Write(append(js, '\n'))
		out.Sync()
		mu.Unlock()
		resp, _ := ptraceotlp.NewExportResponse().MarshalProto()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.Write(resp)
	})
	panic(http.ListenAndServe("127.0.0.1:"+os.Args[1], nil))
}
