//! The HTTP/1.1 side of CP-021, sans-I/O (WP-D0-16 plan §3.7): the request head, body framing, the single
//! percent-decoding, and the aws-chunked content decoder. The lb's connection task drives them.

pub mod aws_chunked;
pub mod head;
pub mod pct;
pub mod te_chunked;
