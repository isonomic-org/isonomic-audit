FROM node:20
WORKDIR /app
COPY . .
CMD ["node", "index.js"]
FROM ubuntu:22.04
RUN apt-get update
USER root
CMD ["bash"]
FROM python:3.11
USER 0
CMD ["python", "app.py"]
FROM alpine
FROM debian:bookworm
COPY --from=0 /bin/app /bin/app
CMD ["/bin/app"]