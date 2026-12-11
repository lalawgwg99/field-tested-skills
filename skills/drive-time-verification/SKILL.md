---
name: drive-time-verification
description: Verify drive time and distance before quoting delivery fees, service areas, or travel times. Use when pricing delivery by district, publishing travel-time tables, or building multi-stop route links. Core rule - never route to an administrative boundary centroid; use the town office or main settlement, check the pin lands somewhere real, and publish only routes you actually verified.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Pure Markdown rules, zero dependencies; verification uses Google Maps or any routing tool.
---

# Drive-Time Verification — Route to Where People Actually Are

Geocoders love administrative centroids: the geometric center of a district
boundary. For a mountain township that point can sit on an uninhabited
ridge; for a lakeside district, in the water. Route to it and your drive
time is fiction — in the case behind this skill, centroid routing quoted
90 minutes to a township whose town office is a 52-minute drive, and 125
minutes where the real settlement is 83. Delivery fees priced off those
numbers lose money or lose customers. The fix is endpoint discipline.

## Pick a Real Endpoint First

- Destination = the town office, main settlement, or the actual address —
  a place a driver would really stop. Never the administrative boundary
  centroid.
- Look at the pin on the map before routing. If it lands in water, on a
  mountain, or in an empty area, move it to the settlement and route
  again.
- Road name with no map result? Ask for the exact address or a landmark.
  Do not substitute the district center and hope; an unverified endpoint
  makes the whole route unverified.

## Verify Each Route

- Open a real route from the true origin to the chosen endpoint in Google
  Maps (or your routing tool) and read distance and drive time from that
  route. Record both together — time without distance hides detours,
  distance without time hides mountain roads.
- Recheck any district whose time looks far from its neighbors without a
  clear geographic reason. Outliers are usually endpoint errors, not
  geography.
- Geocode failure = unverified route. Do not publish a time for it, do
  not interpolate from neighbors and present it as measured.

## Multi-Stop Links

- One Google Maps directions link holds at most 10 places, counting start
  and end. An 11th stop is silently dropped — the link still opens, one
  customer just never gets visited.
- Split longer runs into multiple links, then open each link and confirm
  every stop appears before sending the set to a driver.

## Publish Only Verified Numbers

- Publish only the districts verified in this pass, distance and drive
  time side by side for each.
- Leave unverified districts out until verified. A gap in the table is
  honest; a fabricated time is a pricing error.
- Keep the internal verified table separate from customer-facing material.
  If a number is not precise enough to print, it does not go on the
  poster.
- When a published time turns out wrong, correct it openly with the wrong
  value and the verified value side by side, so anyone who priced off the
  old number can see the delta.
