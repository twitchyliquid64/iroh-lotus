# Running lotusd in Kubernetes

Images are published to `ghcr.io/twitchyliquid64/iroh-lotus` for `linux/amd64` and
`linux/arm64`. Each release is tagged with its version (`0.0.4`) and `latest`. Every push to
`main` is published as `main` and as an immutable `sha-<commit>`. Use a version tag or a
`sha-` tag instead of `main` or `latest` for a deployment that must not change when a pod is
rescheduled. The binaries are static, so the image is `distroless/static` and has no shell
or package manager.
`lotusd`, `lotusctl` and `lotusweb` are all on `PATH`. `LOTUS_STATE_DIR` is preset to
`/var/lib/lotus`, so `kubectl exec … lotusctl status` finds the control socket without a
setting for its location.

```sh
docker run --rm -v lotus:/var/lib/lotus ghcr.io/twitchyliquid64/iroh-lotus:latest
```

## Deployment requirements

The identity of a node is in the state directory. The identity is the signing key, the
endpoint id, and the `cluster-nodes` entry that the ledger holds for the node. This has
three consequences for the steps below:

- **Use one replica per state directory, and never clone the volume.** Two daemons on
  copies of one state dir are two nodes that claim one endpoint id. `addr_publish`
  intentionally does not capture an entry that is listed under another endpoint. Thus the
  copy does not take over the entry. It stays unlisted.
- **The volume is the node.** If you lose the volume, the node is gone from the cluster.
  Its `cluster-nodes` entry stays in the ledger, and the node must join again with a new
  invite. Back up the volume, or accept a new join as the recovery procedure.
- **The node joins one time, out of band.** `lotusd bootstrap` refuses a state directory
  that already contains a cluster (`AlreadyInitialized`). Thus it cannot be an init
  container that runs on every start: the second start fails, and the pod goes into a
  crash loop. The `--force` flag is *destructive*: it replaces the cluster that is already
  there. In an init container, this discards the identity of the node on every restart.
  Use the one-shot Job below to bootstrap instead.

## 1. Namespace, volume, and the invite

Make the invite with `lotusctl invite`, on a node that is already in the cluster. The
invite is a credential, and it can be redeemed one time.

```sh
kubectl create namespace lotus
kubectl -n lotus create secret generic lotus-invite --from-literal=invite='lotus1…'
```

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: lotus-state
  namespace: lotus
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 5Gi
```

## 2. Join the cluster one time

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: lotus-bootstrap
  namespace: lotus
spec:
  backoffLimit: 2
  template:
    spec:
      restartPolicy: Never
      securityContext:
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
      containers:
        - name: bootstrap
          image: ghcr.io/twitchyliquid64/iroh-lotus:latest
          # The invite is an argument, so it would otherwise be visible in the pod
          # spec to anyone who can read it; $(…) is Kubernetes' own env substitution,
          # not a shell — the image has no shell to expand it.
          args: ["lotusd", "bootstrap", "$(LOTUS_INVITE)"]
          env:
            - name: LOTUS_INVITE
              valueFrom:
                secretKeyRef:
                  name: lotus-invite
                  key: invite
          volumeMounts:
            - name: state
              mountPath: /var/lib/lotus
      volumes:
        - name: state
          persistentVolumeClaim:
            claimName: lotus-state
```

Wait for the Job to complete. Then delete the Secret, because the invite is redeemed:

```sh
kubectl -n lotus wait --for=condition=complete job/lotus-bootstrap --timeout=120s
kubectl -n lotus delete secret lotus-invite
```

## 3. Run the daemon

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: lotusd
  namespace: lotus
spec:
  replicas: 1
  serviceName: lotusd
  selector:
    matchLabels:
      app: lotusd
  template:
    metadata:
      labels:
        app: lotusd
    spec:
      securityContext:
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
      containers:
        - name: lotusd
          image: ghcr.io/twitchyliquid64/iroh-lotus:latest
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          # `lotusctl status` answers over the control socket, so it succeeds only
          # once the daemon is actually serving — not merely running.
          readinessProbe:
            exec:
              command: ["lotusctl", "status"]
            periodSeconds: 10
          livenessProbe:
            exec:
              command: ["lotusctl", "status"]
            periodSeconds: 30
            failureThreshold: 3
          volumeMounts:
            - name: state
              mountPath: /var/lib/lotus

        # Optional. lotusweb binds 127.0.0.1:8080 by default, which nothing outside
        # the pod can reach, so it is told to bind the pod's own address. It shares
        # the daemon's state dir because that is where the control socket is, and it
        # can write to the ledger — put an authenticating proxy in front of it, or
        # leave it out and use `kubectl exec … lotusctl`.
        - name: lotusweb
          image: ghcr.io/twitchyliquid64/iroh-lotus:latest
          args: ["lotusweb", "--listen", "0.0.0.0:8080"]
          ports:
            - name: http
              containerPort: 8080
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          volumeMounts:
            - name: state
              mountPath: /var/lib/lotus

      volumes:
        - name: state
          persistentVolumeClaim:
            claimName: lotus-state
```

```yaml
apiVersion: v1
kind: Service
metadata:
  name: lotusd
  namespace: lotus
spec:
  selector:
    app: lotusd
  ports:
    - name: http
      port: 8080
      targetPort: http
```

Make sure that the node communicates with the cluster. The peers must show `connected`, and
the head must move:

```sh
kubectl -n lotus exec statefulset/lotusd -c lotusd -- lotusctl status
```

## Networking

The daemon dials out. Nothing needs to reach it on a fixed port, so you do not need a
`hostPort` or an inbound rule. The daemon selects an ephemeral UDP port and connects to
peers through iroh hole-punching. If hole-punching fails, it uses the n0 relays.
`--relay https://relay.example.com` uses your own relay server instead. `--relay none`
turns relays off and allows only direct connections. On pod networking, this usually
means that the node communicates only with peers that it can route to directly.

Pod addresses cause one problem: the IP address of a pod is not reachable from outside the
cluster, and it changes on every reschedule. `addr_publish` publishes the address of the
node again each time it moves, so the ledger stays current automatically. During this
time, the relay carries the traffic. If peers are on the same LAN as the node and you want
them to connect directly, set `hostNetwork: true`. This puts the daemon on the addresses of
the Kubernetes node itself. The disadvantage is that the pod can see the whole network
namespace of the host.

### IPv6 only

On a dual-stack pod, the daemon also uses IPv4. It binds an IPv4 socket next to the IPv6
socket, probes and reaches the relays over IPv4, and lists its IPv4 pod and NAT addresses
in the ledger. `--bind '[::]:0'` (or `LOTUS_BIND='[::]:0'`) stops all IPv4 use: no IPv4
socket, no IPv4 probes, relays reached only at their AAAA addresses, no port mapping, and
no IPv4 address published or dialled. Set it on the `bootstrap` init container and on the
daemon, because both run an endpoint. `lotusctl status` shows the active family as
`ip-family`.

```yaml
          env:
            - name: LOTUS_BIND
              value: "[::]:0"
```

Name lookups still go to the nameservers in `/etc/resolv.conf` of the pod. If a pod must
not use IPv4 at all, those nameservers must also have IPv6 addresses. `--bind 0.0.0.0:0`
does the opposite (IPv4 only). A fixed port (`--bind '[::]:7842'`) works in the same way.
