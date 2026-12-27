# Phantom Premiere

Лига ЦТФ · FORENSICS

## `./recon`

I got to this one after the CTF was over, so I missed the description. All I had was `movie.mp6` and `kdm.json`. I'd seen plenty of MP4s, but this was my first MP6. Apparently it was a first for `file` as well.

```sh
file movie.mp6
xxd -g 1 -l 52 movie.mp6
```

```text
movie.mp6: data
00000000: 4d 50 36 00 2c 00 00 00 7b 22 74 69 74 6c 65 22  MP6.,...{"title"
00000010: 3a 22 43 6c 61 73 73 69 66 69 65 64 22 2c 22 61  :"Classified","a
00000020: 75 64 69 6f 5f 62 79 74 65 73 22 3a 31 34 34 31  udio_bytes":1441
00000030: 38 36 34 7d                                      864}
```

The JSON was easy to spot on the right. The first four bytes read `MP6\x00`. That left `2c 00 00 00` between the signature and the opening brace. Read as a little-endian integer, that's `44`. I counted the bytes in the JSON, braces included. Exactly 44.

```python
from pathlib import Path
import json
import struct

data = Path("movie.mp6").read_bytes()
size, = struct.unpack_from("<I", data, 4)
start = 8 + size
header = json.loads(data[8:start])
end = start + header["audio_bytes"]
print(data[8:start].decode())
```

`unpack_from` reads directly from `data` starting at offset 4. `<` gives me little-endian byte order and `I` reads a four-byte unsigned integer. The comma after `size` unpacks the tuple that `struct` returns even for a single value.

```text
{"title":"Classified","audio_bytes":1441864}
```

That's where the 52 in the `xxd` command came from. I took `data[start:end]` for the audio, 1,441,864 bytes starting at offset `8 + 44 = 52`. The entire file is 1,815,370 bytes, which leaves `1815370 - 52 - 1441864 = 373454` bytes for the video.

## `./wav`

In `kdm.json` I found `master_key_hex` and a `crypt_mode` of `xor+aes-cbc-128`. I started with the audio. Here are the first 16 bytes before and after the XOR with the key from the KDM.

```text
01 3c 36 23 32 53 73 63 25 24 22 0e 03 14 45 12
52 49 46 46 40 00 16 00 57 41 56 45 66 6d 74 20  RIFF@...WAVEfmt
```

`RIFF` at the start and `WAVE` at offset 8. I made this a bit harder for myself. I'd wrapped each byte in `hex()` and ended up with a list of strings like `['0x52', '0x49', '0x46', '0x46']`. I dropped `hex()`, passed the integers to `bytearray` and saved the result as `audio.wav`.

```sh
file audio.wav
```

```text
audio.wav: RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, mono 44100 Hz
```

## `./dtmf`

I hit play and heard someone dialing a number. I opened the WAV in Audacity, switched to spectrogram view and zoomed in on the first three keypresses.

![Spectrogram of the first three keypresses, 8 4 4](img/dtmf.png)

Two horizontal lines per keypress. The second and third presses have the same pair of frequencies. That's DTMF. The lower frequency gives me the row and the higher one gives me the column.

| Hz | 1209 | 1336 | 1477 | 1633 |
| ---: | :---: | :---: | :---: | :---: |
| 697 | 1 | 2 | 3 | A |
| 770 | 4 | 5 | 6 | B |
| 852 | 7 | 8 | 9 | C |
| 941 | * | 0 | # | D |

I wrote down the first few groups by hand.

```text
8 44 33 0 7777 666 88 66 8 777 2 # 222 55 0
```

On an old phone keypad `8` had `TUV`, `4` had `GHI` and `3` had `DEF`. Press `8` once, `4` twice and `3` twice and you get `THE`. I kept going and got `THE SOUNTRACK`. Where did the `D` go?

## `./fft`

I decided to check my transcription with Python. I went back to Audacity and measured the timing. The first tone starts one second in. Each tone lasts 100 ms with a 50 ms gap before the next one.

```python
import wave
import numpy as np

with wave.open("audio.wav", "rb") as wav:
    rate = wav.getframerate()
    samples = np.frombuffer(wav.readframes(wav.getnframes()), dtype="<i2")

start = rate
duration = round(rate * 0.1)
step = duration + round(rate * 0.05)
```

`wave` takes care of the WAV header. The file is 16-bit mono, so each pair of bytes gives me one signed sample. At 44,100 Hz that's 4,410 samples per tone and another 2,205 for the gap. The first two tones are `samples[44100:48510]` and `samples[50715:55125]`.

Now I needed the two frequencies I'd been reading off the spectrogram. I tried it on the first `8`.

```python
freqs = np.fft.rfftfreq(duration, d=1 / rate)

def peaks(tone):
    spectrum = np.abs(np.fft.rfft(tone))
    indices = np.argsort(spectrum)[-2:]
    return np.sort(freqs[indices])

print(*peaks(samples[start:start + duration]))
```

```text
850.0 1340.0
```

`rfft` gives me the frequency components of the signal and `abs` gives me their magnitudes. I tried `[:2]` on the result of `argsort` first and picked the two weakest components. The indices come back in ascending order of magnitude, so I switched to `[-2:]` and looked up those two indices in `freqs`.

The table says `852` and `1336` Hz for `8`. Why did I get `850` and `1340`? With 4,410 samples the spacing between FFT bins is `44100 / 4410 = 10` Hz. There isn't even an entry for `852` in `freqs`.

I put the row and column frequencies into two arrays. For `850` the absolute differences from the four row frequencies are `[153, 80, 2, 91]`. The smallest one is at index 2, the third row. The closest match for `1340` is `1336` at column index 1. Sure enough, `keys[2][1]` gives me `8`.

```python
rows = np.array([697, 770, 852, 941])
cols = np.array([1209, 1336, 1477, 1633])
keys = ["123A", "456B", "789C", "*0#D"]
```

I moved through the recording 6,615 samples at a time, keeping only full windows of 4,410 samples. I allowed up to 10 Hz of error on each frequency.

```python
ans = []
for i in range(start, len(samples) - duration + 1, step):
    low, high = peaks(samples[i:i + duration])
    row = np.argmin(np.abs(rows - low))
    col = np.argmin(np.abs(cols - high))
    if abs(rows[row] - low) > 10 or abs(cols[col] - high) > 10:
        continue
    ans.append(keys[row][col])
print("".join(ans))
```

Why bother with a cutoff if `argmin` always finds the closest match? At `15.40` seconds the two strongest peaks were at `390` and `3310` Hz. Without that check the decoder would have picked `A`. The last six of the 102 full windows failed the check, leaving 96 keypresses.

```text
84433077776668866387772#22255033344466433777#7#777444668777708443307#777666533222866677705533999
```

## `./multi-tap`

I grouped the first few digits and lined them up with my notes from Audacity.

```text
Audacity  8 44 33 0 7777 666 88 66   8 777 2 # 222 55
Python    8 44 33 0 7777 666 88 66 3 8 777 2 # 222 55
          T H  E    S    O   U  N  D T R   A   C   K
```

There was my missing `3`. That also explained the `#`. Both `A` and `C` live on the same key. If I strip the `#` from `2#222` up front, I get `2222`. There's no fourth letter in `ABC`.

I used `groupby` to group consecutive presses of the same key first, then skipped the `#` groups. A `0` gives me a space.

```python
from itertools import groupby

keyboard = dict(zip("023456789", [" ", "ABC", "DEF", "GHI", "JKL",
                                  "MNO", "PQRS", "TUV", "WXYZ"]))
message = ""
for digit, group in groupby("".join(ans)):
    if digit == "#":
        continue
    count = len(list(group))
    message += keyboard[digit][count - 1]
print(message)
```

For `777` I counted three presses, subtracted one and got `"PQRS"[2]`, or `R`. My favorite bit was `777#7#777` in the middle of the message. All three letters of `RPR` in `FINGERPRINTS` came from the same key.

```text
THE SOUNDTRACK FINGERPRINTS THE PROJECTOR KEY
```

## `./flag`

The word that caught my eye was `FINGERPRINTS`. The video key turned out to be the MD5 of the recovered WAV. The IV was right after the header at the start of the video stream.

I got a 900-frame H.264 stream. The first screen reads `INTERNAL SCREENING / SIGNAL LOCKED`. The audio ends at `00:16.35`. At `00:18` the flag takes the place of `SIGNAL LOCKED`.

![Ghost Cinemas, the frame with the flag at 00:18](img/premiere.png)

```text
flag{MP6_REEL_1V5_7C9A2E}
```
