# gate

A lightweight, zero-allocation philosophy, generic-driven middleware kit for Go's native `net/http`. Designed to replace heavy frameworks like Gin/Echo while maintaining type safety.

## Features
- **Generic JWT Authentication**: Decouple your domain `UserClaim` from the middleware layer.
- **Onion Architecture Chaining**: Clean and standard execution flow.
- **Defensive Design**: Built-in protection against JWT `none` algorithm attacks and isolated panic recovery.
- **Route Grouping**: Native `http.ServeMux` extension without external routing dependencies.

## Installation

```bash
go get [github.com/jimmywmt/gate](https://github.com/jimmywmt/gate)
