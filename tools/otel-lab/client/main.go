// OpenTelemetry lab client: HTTP requests instrumented with the upstream otelhttp transport
// (CLIENT span, W3C traceparent header) and otelhttptrace (net/http/httptrace phase spans),
// exported over OTLP/HTTP. Lab only; see lab/run_otel_capture.sh.
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/httptrace/otelhttptrace"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

func main() {
	ctx := context.Background()
	exp, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpoint("127.0.0.1:4318"), otlptracehttp.WithInsecure())
	if err != nil {
		panic(err)
	}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp),
		sdktrace.WithResource(resource.NewSchemaless(semconv.ServiceName("lab-client"))))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	defer tp.Shutdown(ctx)

	client := &http.Client{Transport: otelhttp.NewTransport(&http.Transport{Proxy: nil, DisableKeepAlives: false},
		otelhttp.WithClientTrace(func(c context.Context) *httptrace.ClientTrace { return otelhttptrace.NewClientTrace(c) }))}
	for _, url := range os.Args[1:] {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, err := client.Do(req)
		if err != nil {
			fmt.Println("error", url, err)
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		fmt.Println(resp.StatusCode, url)
		time.Sleep(300 * time.Millisecond)
	}
}
