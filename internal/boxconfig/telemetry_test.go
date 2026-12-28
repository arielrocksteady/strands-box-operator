/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package boxconfig

import (
	"flag"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

const boxHeader = "x-fleet-box"

func parseTelemetry(args ...string) (TelemetryTargets, error) {
	var targets TelemetryTargets
	flags := flag.NewFlagSet("manager", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	targets.BindFlags(flags)
	return targets, flags.Parse(args)
}

func TestTelemetryFlags(t *testing.T) {
	const (
		hub, collector = "http://hub.fleet:4318", "http://collector.monitoring:4318"
		box, fixed     = "--telemetry-header=" + boxHeader + "={box}", "--telemetry-header=x-fixed=a=b"
	)
	fleet := Telemetry{Endpoint: hub, Headers: map[string]string{boxHeader: "{box}", "x-fixed": "a=b"}}

	for name, test := range map[string]struct {
		env  string
		args []string
		want TelemetryTargets
	}{
		"no flag": {want: TelemetryTargets{{}}},
		"the variable": {
			env:  hub,
			args: []string{box, fixed},
			want: TelemetryTargets{fleet},
		},
		"a flag replaces the variable":         {env: hub, args: []string{"--telemetry-endpoint=" + collector}, want: TelemetryTargets{{Endpoint: collector}}},
		"an empty flag turns the variable off": {env: hub, args: []string{"--telemetry-endpoint="}, want: TelemetryTargets{{}}},
		"headers before the only endpoint": {
			args: []string{box, fixed, "--telemetry-endpoint=" + hub},
			want: TelemetryTargets{fleet},
		},
		"each endpoint has its own settings": {
			args: []string{
				"--telemetry-endpoint=" + hub, box, fixed,
				"--telemetry-endpoint=" + collector, "--telemetry-include=deny", "--telemetry-accepts=logs",
				"--telemetry-endpoint=" + collector, "--telemetry-include=permit,trace", "--telemetry-accepts=traces,metrics",
			},
			want: TelemetryTargets{
				fleet,
				{Endpoint: collector, Include: []string{"deny"}, Accepts: []string{"logs"}},
				{Endpoint: collector, Include: []string{"permit", "trace"}, Accepts: []string{"traces", "metrics"}},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("BOX_TELEMETRY_ENDPOINT", test.env)
			got, err := parseTelemetry(test.args...)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("targets = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestTelemetryFlagsRefuseWhatBoxRefuses(t *testing.T) {
	for arg, want := range map[string]string{
		"--telemetry-header=x-fleet-box":       "is not name=value",
		"--telemetry-header==a":                "is not name=value",
		"--telemetry-include=":                 `"" is not one of`,
		"--telemetry-include=deny,permits":     `"permits" is not one of deny,permit,trace,logs,metrics`,
		"--telemetry-include=mcp_tool_calls":   `"mcp_tool_calls" is not one of`,
		"--telemetry-include=deny,permit,deny": `"deny" comes twice`,
		"--telemetry-accepts=trace":            `"trace" is not one of traces,logs,metrics`,
	} {
		if _, err := parseTelemetry(arg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", arg, err, want)
		}
	}
}

func TestRenderSendsRecordsToEveryTarget(t *testing.T) {
	box := sampleBox()
	box.Namespace = "agents"
	fleet := Telemetry{
		Endpoint: "http://hub.fleet:4318",
		Headers:  map[string]string{boxHeader: "{box}", "x-fleet-group": "{namespace}", "x-team": "a"},
	}
	collector := Telemetry{Endpoint: "http://collector.monitoring:4318", Include: includeWords[:2], Accepts: acceptsWords[1:2]}
	text, err := Render(box, TelemetryTargets{fleet, collector})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Telemetry map[string]telemetryTable
	}
	if err := toml.Unmarshal([]byte(text), &got); err != nil {
		t.Fatalf("the rendered file is not TOML: %v\n%s", err, text)
	}
	want := map[string]telemetryTable{
		"operator": {
			Kind: "otlp", Destination: fleet.Endpoint,
			Headers: map[string]string{boxHeader: box.Name, "x-fleet-group": "agents", "x-team": "a"},
		},
		"operator-2": {Kind: "otlp", Destination: collector.Endpoint, Include: collector.Include, Accepts: collector.Accepts},
		"records":    {Kind: "file", Destination: RecordsFile},
	}
	if !reflect.DeepEqual(got.Telemetry, want) {
		t.Errorf("telemetry = %+v, want %+v", got.Telemetry, want)
	}
}

func TestRenderWithoutAnAddressKeepsTheDefaultRecordsFile(t *testing.T) {
	text, err := Render(sampleBox(), TelemetryTargets{{Headers: map[string]string{boxHeader: "a"}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "telemetry") {
		t.Errorf("the rendered file has a telemetry table:\n%s", text)
	}
}
