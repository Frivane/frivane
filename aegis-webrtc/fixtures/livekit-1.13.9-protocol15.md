# Protocol 15 decoder fixtures

`livekit-1.13.9-protocol15.json` contains **synthetic protobuf**, not a live
capture. Schema provenance is the repository's
`docs/operations/sfu-livekit-signal-response-audit.md`: LiveKit 1.13.9,
`livekit/protocol` a935cd67c29a. Upstream Go/proto sources are not vendored;
no sources or captures were downloaded for these tests.

- JoinResponse: room (1), participant (2); Room: sid (1), name (2).
  `join_deferred` omits room.sid but retains room name and participant identity.
- SignalResponse.room_update (11): RoomUpdate.room (1), with the same Room.
  `room_foreign` changes name; `room_rebound` changes the established SID.
- connection_quality (12): repeated updates (1), participant_sid (1),
  quality (2) = LOST (3). It conveys no media authority.
- subscribed_quality_update (14): track_sid (1), subscribed_qualities (2),
  HIGH (2) enabled. It does not change the encoder or admit another track.
- request_response (22): request_id (1) = 1, reason (2) = 0 (OK).
  The body is checked then discarded, including successful responses.
  `request_refusal` uses a nonzero reason and is discarded in the same way.
- leave (8): reason (2) = 3, extra regions message (4), default action = 0.
  This is a graceful **terminal disconnect**, not session continuation.

Both role decoders consume the same fixtures. They do not establish live
interoperability or authorize changing the request's protocol from 9 to 15.
