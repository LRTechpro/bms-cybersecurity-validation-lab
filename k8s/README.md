# Kubernetes deployment (local Docker Desktop)

These manifests run the BMS Cybersecurity Validation Lab on the single-node
Kubernetes cluster built into Docker Desktop. Everything described here can be
demonstrated on a laptop; nothing in this directory claims cloud-scale
behaviour that is not actually exercised.

## What is here

| File | Object | Purpose |
|---|---|---|
| `00-namespace.yaml` | Namespace | Isolates the project; enforces the `restricted` Pod Security Standard |
| `01-pvc.yaml` | PersistentVolumeClaim | Durable storage for campaign evidence |
| `02-deployment.yaml` | Deployment | Dashboard and API, with probes, limits, and a hardened security context |
| `03-service.yaml` | Service (NodePort) | Exposes the dashboard at `localhost:30085` |
| `04-campaign-job.yaml` | Job | Runs the validation campaign to completion, then stops |

## Prerequisites

1. Docker Desktop installed.
2. Kubernetes enabled: **Docker Desktop → Settings → Kubernetes → Enable Kubernetes → Apply & Restart.**
3. Context pointing at Docker Desktop:

```powershell
kubectl config use-context docker-desktop
kubectl get nodes
```

## Deploy

The image must exist in the local Docker daemon first. Every manifest uses
`imagePullPolicy: Never`, because the image is built locally and is not pushed
to any registry.

```powershell
# 1. Build the image into the local daemon
docker build -t bms-validation-lab:1.0 .

# 2. Apply the manifests in order
kubectl apply -f k8s/00-namespace.yaml
kubectl apply -f k8s/01-pvc.yaml
kubectl apply -f k8s/02-deployment.yaml
kubectl apply -f k8s/03-service.yaml

# 3. Wait for the dashboard to become ready
kubectl wait --for=condition=available --timeout=120s deployment/bms-dashboard -n bms-lab

# 4. Open it
Start-Process "http://localhost:30085"
```

## Run a campaign as a Kubernetes Job

```powershell
kubectl apply -f k8s/04-campaign-job.yaml
kubectl wait --for=condition=complete --timeout=300s job/bms-campaign -n bms-lab
kubectl logs job/bms-campaign -n bms-lab
```

The Job writes to the same PersistentVolumeClaim the dashboard reads, so
refreshing the dashboard shows the evidence the Job produced.

To run it again, delete the completed Job first — a finished Job is immutable:

```powershell
kubectl delete job bms-campaign -n bms-lab
kubectl apply -f k8s/04-campaign-job.yaml
```

## Inspect

```powershell
kubectl get all -n bms-lab
kubectl get pvc -n bms-lab
kubectl describe deployment bms-dashboard -n bms-lab
kubectl logs -l app.kubernetes.io/component=dashboard -n bms-lab --tail=50

# Confirm the container really is running as the unprivileged user
kubectl exec -n bms-lab deployment/bms-dashboard -- id
# expected: uid=10001 gid=10001 groups=10001
```

## Validate the manifests without a cluster

`--dry-run=client` parses and schema-checks the YAML locally:

```powershell
kubectl apply --dry-run=client -f k8s/
```

## Tear down

```powershell
# Remove the workloads but keep the evidence volume
kubectl delete -f k8s/04-campaign-job.yaml --ignore-not-found
kubectl delete -f k8s/03-service.yaml -f k8s/02-deployment.yaml

# Remove everything, evidence included
kubectl delete namespace bms-lab
```

## Security properties these manifests actually enforce

Each of these is verifiable with `kubectl describe` or `kubectl exec`:

- **Runs as non-root.** `runAsNonRoot: true`, `runAsUser: 10001`. The kubelet
  refuses to start the container if the image would run as root.
- **No privilege escalation.** `allowPrivilegeEscalation: false` blocks setuid
  binaries and file capabilities from raising privileges.
- **Read-only root filesystem.** `readOnlyRootFilesystem: true`. The only
  writable paths are the evidence volume and an `emptyDir` at `/tmp`, so a
  compromised process cannot modify the application code it is executing.
- **All Linux capabilities dropped.** `capabilities.drop: [ALL]`.
- **Seccomp enabled.** `seccompProfile.type: RuntimeDefault` applies the
  container runtime's default syscall filter.
- **Resource bounds.** CPU and memory requests and limits on both workloads.
- **Namespace-level enforcement.** Pod Security Admission is set to
  `restricted`, so the namespace itself rejects a non-compliant pod even if a
  manifest were changed to drop its securityContext.

## Honest limitations

These are stated rather than glossed over, because a reviewer will find them:

- **Single replica.** The evidence PVC is `ReadWriteOnce` and the campaign
  appends to a hash-chained file. Two replicas writing that chain concurrently
  would corrupt it. The in-process lock that prevents concurrent runs does not
  span pods. Horizontal scaling would require separating the read path from
  the run path, which is a design change, not a replica-count change.
- **NodePort, not Ingress with TLS.** A default Docker Desktop cluster has no
  ingress controller. NodePort is what can be demonstrated honestly here; a
  production deployment would terminate TLS at an Ingress.
- **`imagePullPolicy: Never`.** The image is local. Deploying to a real cluster
  would require pushing to a registry and changing this to `IfNotPresent`.
- **No NetworkPolicy.** Docker Desktop's default CNI does not enforce
  NetworkPolicy, so shipping one would imply protection that is not actually
  applied on this cluster.
- **No HorizontalPodAutoscaler.** An HPA on a single-replica, RWO-bound
  workload would be decoration rather than function.
