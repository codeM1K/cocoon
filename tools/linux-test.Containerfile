# Linux verification environment (COC-TR-014): Fedora with systemd as PID 1, so that service
# discovery sees real units, and a non-root user, so that file-permission checks are not bypassed.
#
#   podman build -t cocoon-linux-test -f tools/linux-test.Containerfile .
#   podman run -d --name cocoon-linux --systemd=always cocoon-linux-test
#   git ls-files -z | tar --null -cf - -T - | podman exec -i cocoon-linux tar -x -C /home/tester/cocoon
#   podman exec cocoon-linux chown -R tester:tester /home/tester/cocoon
#   podman exec -u tester -w /home/tester/cocoon cocoon-linux python3 -m pytest
#   podman exec -u tester -w /home/tester/cocoon cocoon-linux python3 tools/posix_checks.py
FROM registry.fedoraproject.org/fedora:44
RUN dnf -y install python3 python3-pip git systemd procps-ng openssh-server cronie && dnf clean all
RUN python3 -m pip install --no-cache-dir "cryptography>=42" "pydantic>=2.6" "psutil>=5.9" pytest
RUN useradd -m tester && mkdir /home/tester/cocoon && chown tester:tester /home/tester/cocoon \
    && systemctl enable sshd crond \
    && printf '[user]\n\temail = tester@example.invalid\n\tname = tester\n' > /home/tester/.gitconfig \
    && chown tester:tester /home/tester/.gitconfig
CMD ["/sbin/init"]
