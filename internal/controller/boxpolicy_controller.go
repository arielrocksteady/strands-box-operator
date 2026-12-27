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
	"context"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	boxv1alpha1 "github.com/strands-agents/box/operator/api/v1alpha1"
)

// BoxPolicyReconciler reports on each BoxPolicy in its status. It never changes a spec, a label, an
// annotation or a finalizer: the policy belongs to whoever wrote it.
type BoxPolicyReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

// Reconcile sets the Accepted condition of one BoxPolicy.
func (r *BoxPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	policy := &boxv1alpha1.BoxPolicy{}
	if err := r.Get(ctx, req.NamespacedName, policy); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	condition := metav1.Condition{
		Type:               boxv1alpha1.BoxPolicyConditionAccepted,
		Status:             metav1.ConditionTrue,
		Reason:             boxv1alpha1.BoxPolicyReasonAccepted,
		Message:            "The operator uses this policy.",
		ObservedGeneration: policy.Generation,
	}
	if reason, message := guardProblem(policy); reason != "" {
		condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, reason, message
	}
	before := policy.DeepCopy()
	policy.Status.ObservedGeneration = policy.Generation
	if !meta.SetStatusCondition(&policy.Status.Conditions, condition) && before.Status.ObservedGeneration == policy.Generation {
		return ctrl.Result{}, nil
	}
	return ctrl.Result{}, client.IgnoreNotFound(r.Status().Patch(ctx, policy, client.MergeFrom(before)))
}

// SetupWithManager sets up the controller with the Manager.
func (r *BoxPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&boxv1alpha1.BoxPolicy{}).
		Named("boxpolicy").
		Complete(r)
}
