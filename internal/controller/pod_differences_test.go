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

package controller

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
)

func TestPodDifferences(t *testing.T) {
	reconciler := &BoxReconciler{RuntimeImage: testRuntimeImage, AppArmor: &corev1.AppArmorProfile{Type: corev1.AppArmorProfileTypeUnconfined}}
	box := &boxv1alpha1.Box{
		ObjectMeta: metav1.ObjectMeta{Namespace: "agents", Name: agentName},
		Spec:       boxv1alpha1.BoxSpec{Image: agentImage, Command: []string{agentCommand}, State: boxv1alpha1.VolumeSpec{Ephemeral: true}},
	}
	wanted := reconciler.buildWorkload(box, "hash").template.Spec
	sidecar := corev1.Container{Name: "mesh-proxy", Image: "example.com/proxy:1"}

	cases := []struct {
		name   string
		change func(*corev1.PodSpec)
		want   string
	}{
		{"the pod of the template", func(*corev1.PodSpec) {}, ""},
		{"a container of the cluster that mounts nothing of Box", func(pod *corev1.PodSpec) {
			pod.Containers = append(pod.Containers, sidecar)
			pod.InitContainers = append(pod.InitContainers, sidecar)
			pod.Volumes = append(pod.Volumes, corev1.Volume{Name: "mesh"})
		}, ""},
		{"a variable on the box container", func(pod *corev1.PodSpec) {
			pod.Containers[0].Env = append(pod.Containers[0].Env, corev1.EnvVar{Name: trustEnv, Value: "/tmp/ca.pem"})
		}, "the variables of the container box"},
		{"variables from another object", func(pod *corev1.PodSpec) {
			pod.Containers[0].EnvFrom = []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{}}}
		}, "the variables of the container box"},
		{"another command", func(pod *corev1.PodSpec) { pod.Containers[0].Command = []string{agentCommand} },
			"the command of the container box"},
		{"another image", func(pod *corev1.PodSpec) { pod.Containers[0].Image = "example.com/other:1" },
			"the image of the container box"},
		{"one more mount", func(pod *corev1.PodSpec) {
			pod.Containers[0].VolumeMounts = append(pod.Containers[0].VolumeMounts, corev1.VolumeMount{Name: "mesh", MountPath: "/mesh"})
		}, "the mounts of the container box"},
		{"a privileged box container", func(pod *corev1.PodSpec) { pod.Containers[0].SecurityContext.Privileged = new(true) },
			"the security settings of the container box"},
		{"another policy file", func(pod *corev1.PodSpec) {
			for i := range pod.Volumes {
				if pod.Volumes[i].ConfigMap != nil {
					pod.Volumes[i].ConfigMap = &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "other"}}
				}
			}
		}, "the volume " + configVolume + " has another source"},
		{"another container that mounts the Box runtime", func(pod *corev1.PodSpec) {
			writer := sidecar
			writer.VolumeMounts = []corev1.VolumeMount{{Name: runtimeVolume, MountPath: "/x"}}
			pod.InitContainers = append(pod.InitContainers, writer)
		}, "the init container mesh-proxy mounts the volume " + runtimeVolume},
		{"an install step with another image", func(pod *corev1.PodSpec) { pod.InitContainers[0].Image = "example.com/other:1" },
			"the image of the init container install-box"},
		{"no install step", func(pod *corev1.PodSpec) { pod.InitContainers = pod.InitContainers[1:] },
			"the init container install-box is absent"},
		{"the network of the node", func(pod *corev1.PodSpec) { pod.HostNetwork = true },
			"the pod shares a namespace of the node"},
		{"a service account token", func(pod *corev1.PodSpec) { pod.AutomountServiceAccountToken = nil },
			"the pod gets a service account token"},
		{"a debug container", func(pod *corev1.PodSpec) {
			pod.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug"}}}
		}, "the ephemeral container debug is in the pod"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pod := &corev1.Pod{Spec: *wanted.DeepCopy()}
			c.change(&pod.Spec)
			if got := strings.Join(podDifferences(pod, &wanted), "; "); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
