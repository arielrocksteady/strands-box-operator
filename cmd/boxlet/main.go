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

// Command boxlet is the helper that the operator runs beside Box Core inside a pod.
//
//	boxlet install <dir>   copy the launcher, the Box helpers and boxlet into a shared volume
//	boxlet passwd          write a passwd file that names the user of the pod
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/strands-agents/box/operator/internal/boxlet"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: boxlet install|passwd")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "install":
		if len(os.Args) != 3 {
			fmt.Fprintln(os.Stderr, "usage: boxlet install <dir>")
			os.Exit(2)
		}
		exit(boxlet.Install(os.Args[2]))
	case "passwd":
		fs := flag.NewFlagSet("passwd", flag.ExitOnError)
		source := fs.String("source", "/etc/passwd", "the passwd file of the image")
		out := fs.String("out", "", "the file to write")
		uid := fs.Int("uid", 0, "the user ID that runs Box Core")
		gid := fs.Int("gid", 0, "the group ID that runs Box Core")
		home := fs.String("home", "", "the home of that user")
		_ = fs.Parse(os.Args[2:])
		exit(boxlet.Passwd(*source, *out, *uid, *gid, *home))
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "boxlet:", err)
		os.Exit(1)
	}
}
