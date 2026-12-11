# onAIR agent: prompt assembly, the policy gate, the tool layer and the audit log.
#
# NOT BUILT OR RUN YET. The development server has no container runtime, so this file
# was written and read, never executed. Read docs/container.md before relying on it.
#
# The agent is standard library only, so the image is the Python base image plus this
# repository. Nothing is installed: no pip, no apt.
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# An unprivileged account, and the only two directories it may write: the audit log and
# the password records of the chat front end. Each is the mount point of a volume in
# compose.yaml, and a new volume takes its owner and mode from here.
RUN groupadd --gid 10001 onair \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin onair \
 && install -d -o onair -g onair -m 0700 /audit /accounts

# The repository, owned by root: the agent can read its own code and data, not change them.
# .dockerignore keeps out the git history, local results, tests, documents and .onair/.
WORKDIR /app
COPY . /app

# The command line's default audit path is results/ under the repository. Point it at the
# audit volume, so that a command given without --audit still has somewhere to write.
RUN ln -sT /audit /app/results

USER 10001:10001
ENTRYPOINT ["python", "-m", "onair.cli"]
CMD ["chat", "--member", "m03", "--audit", "/audit/audit-session.jsonl"]
