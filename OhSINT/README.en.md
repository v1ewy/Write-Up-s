# OhSINT

[Writeups](../README.md)

[Basic Pentesting](../BasicPentesting/README.en.md) · [Pickle Rick](../PickleRick/README.en.md)

## Overview

OhSINT is an Easy TryHackMe room built around an OSINT investigation that starts with a publicly available photograph. The exercise involves extracting EXIF metadata, including GPS coordinates and the author's username, and following clues across social media and web pages.

## In plain terms

The photo led to the location where it was taken, the person who took it, their Twitter and GitHub profiles, their blog, and a Wi-Fi access point. It also led to a password hidden in white text on the blog.

## Findings

- Hex Fiend revealed the GPS coordinates (54°17.687778 N, 2°15.022104 W), which point to Yorkshire Dales National Park.
- The metadata listed the author's username as `OWoodflint`.
- A Google search led to a GitHub profile with an email address and a Twitter link.
- The Twitter (X) profile showed the avatar (answer 1) and the BSSID `B4:5D:50:AA:86:41`.
- WiGLE.net identified the SSID (answer 3) and the city (answer 2).
- The WordPress blog revealed the holiday destination (answer 6).
- Selecting all text on the blog page with `Cmd+A` revealed the password in white text (answer 7).

#project #writeup #ohsint #osint #exif
