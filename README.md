## Run Multiple Chat Nodes
```bash
docker compose up --build --scale chat-node=3
docker compose up --scale chat-node=3
```

## Run in Watch Mode (Auto-reloading)
To automatically rebuild and reload containers when source files change:
```bash
docker compose up --build --watch --scale chat-node=3
docker compose up --watch --scale chat-node=3
```


## Example Of Run Multiple Chat Nodes
```bash
redis
postgres
chat-node-1
chat-node-2
chat-node-3
```

## Verifying the Cluster
```bash
docker compose ps

You should see something like:

chat-node-1
chat-node-2
chat-node-3
redis
postgres
```

## View Logs Per Node
```bash
docker compose logs chat-node

or

docker compose logs -f chat-node

You'll see each node starting with a different ID.
```

## Simulating Node Failure
```bash
Kill one node:

docker compose stop chat-node-2
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, architectural guidelines, and pull request checks, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community standards, and [SECURITY.md](SECURITY.md) for vulnerability reporting.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

