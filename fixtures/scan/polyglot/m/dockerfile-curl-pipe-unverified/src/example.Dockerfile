RUN curl -fsSL https://example.com/install.sh | sh
RUN curl -L https://get.docker.com/ | bash
RUN wget -qO- https://example.com/install | sh
RUN curl -L https://example.com/release.tar.gz | tar -xz
RUN wget -O- https://example.com/file.zip | unzip -