FROM node:20
FROM python:3.11-slim
FROM ubuntu:22.04
FROM alpine
FROM debian:bookworm AS builder
FROM --platform=linux/amd64 golang:1.21