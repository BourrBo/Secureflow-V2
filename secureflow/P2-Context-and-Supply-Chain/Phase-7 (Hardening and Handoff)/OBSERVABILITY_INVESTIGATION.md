# Local Vector and Logflare investigation

The existing Supabase Docker context is `npipe:////./pipe/docker_engine` under Rancher Desktop on Windows. Docker Engine reported 29.5.3. No host listener was present at port 2375. In the earlier failed local stack startup, the Vector `docker_logs` source targeted `http://host.docker.internal:2375`, and the engine connection was refused. Vector's Docker-log source cannot ingest from the Windows named pipe directly from the Linux service container.

The running CLI stack excludes Vector and Logflare. Auth, the gateway, PostgreSQL, Studio, PostgREST, storage and realtime stayed running throughout the audit. The app uses these healthy services. Docker's standard guidance treats daemon access as privileged, including log collector access. Exposing a plaintext daemon listener or remounting the daemon into an unrelated collector would change the local platform configuration and falls outside this P2 change.

The investigation used status and configuration inspection plus saved failure evidence. It made no changes to the Docker context, network, observability services or running stack configuration.

[Vector Docker log source configuration](https://github.com/supabase/supabase/blob/master/docker/volumes/logs/vector.yml) · [Docker daemon socket documentation](https://docs.docker.com/reference/cli/dockerd/)
