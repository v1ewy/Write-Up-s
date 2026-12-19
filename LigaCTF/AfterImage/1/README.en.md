# AfterImage 1

Лига ЦТФ · FORENSICS

> After a power failure, a small archive was recovered from an old drive. A few strips of a scan, some notes and a locked recovery archive survived. The owner says the last published message for the organizers is still in there.

## `./recon`

Inside `afterimage.zip` I found 25 images in `tiles/`, two text files and another archive, `vault.zip`. I started with `recovery-card.txt`. It says the first flag is in `vault.zip` and the password is the entire control string, including `key=`. That left me with the images and a known prefix.

```sh
unzip -q afterimage.zip
cd afterimage
cat recovery-card.txt
file tiles/*.png
wc -l notes.txt
tr ' ' '\n' < notes.txt | sort -u | wc -l
```

The reader instructions in `recovery-card.txt` say to process each line separately, add words to the dictionary in order of first appearance and compare the sum for each line against printable ASCII samples. Each strip gives one character.

I counted 26 lines and 128 unique words in `notes.txt`. Then I looked at the dimensions.

```text
tiles/000.png: PNG image data, 32 x 128, 16-bit grayscale, non-interlaced
tiles/001.png: PNG image data, 32 x 95, 16-bit grayscale, non-interlaced
...
tiles/024.png: PNG image data, 32 x 95, 16-bit grayscale, non-interlaced
```

The first image has exactly one row per unique word. There are 95 characters from space (`0x20`) through `~` (`0x7e`), inclusive. That gave me a dictionary in `000.png` and a separate set of character samples for each of the 24 password positions. All the images are 32 pixels wide. Treating a row as a vector gave me 32 coordinates for both words and characters.

## `./low-bytes`

The `16-bit grayscale` part caught my eye. With two bytes per pixel I could change the entire low byte and barely affect the image. I checked the range of each byte across all 25 strips. I used Pillow to read the images and NumPy for the arrays.

```python
from pathlib import Path
import numpy as np
from PIL import Image

paths = sorted(Path("tiles").glob("*.png"))
images = [np.asarray(Image.open(p), dtype=np.int32) for p in paths]
pixels = np.vstack(images)
for part in (pixels >> 8, pixels & 0xff):
    print(part.min(), part.max(), len(np.unique(part)))
```

```text
26 226 200
120 136 17
```

Every strip used just 17 low-byte values centered on 128. Subtracting 128 gave me weights from `-8` to `8`. The first pixel is `41861`, or `0xa385`. Keeping `0x85` gives `133 - 128 = 5`. That's why I converted the pixels to signed `int32` up front. The first six values in `000.png` went from `[133, 121, 120, 122, 121, 128]` to `[5, -7, -8, -6, -7, 0]`.

## `./reader`

I only used `sort -u` to count the words. Sorting them here would break the mapping. The first line reads `box seven came back from the depot with the seal broken`. I assigned row 0 to `box` and row 5 to `the`. Both occurrences of `the` point to row 5, so its vector goes into the sum **twice**.

```python
lines = Path("notes.txt").read_text().splitlines()
words = dict.fromkeys(" ".join(lines).split())
weights = [(im & 0xff) - 128 for im in images]
assert len(words) == len(weights[0]) == 128
vocab = dict(zip(words, weights[0]))
samples = np.stack(weights[1:])  # (24, 95, 32)
```

`dict.fromkeys` keeps the words in the order I first saw them. I used `zip` to pair each word with its row in `000.png`.

The card leaves the scoring function open. I tried the dot product. Scoring the sum against the row for `k` adds up each word's contribution to `k`. The card also gave me a way to check the guess. For one of the notes the first four images should pick rows `75, 69, 89, 29`. Those are the ASCII codes for `key=` minus 32, since row 0 is space.

```python
line = lines[0]
profile = np.sum([vocab[w] for w in line.split()], axis=0)
scores = samples @ profile  # (24, 95)
rows = scores.argmax(axis=1)
result = "".join(chr(32 + i) for i in rows)
```

For the first note the best match in `001.png` was row 11. Adding 32 gave me `chr(43)`, a `+`. The call to `argmax(axis=1)` makes the same choice for all 24 positions. I repeated this for the remaining lines in `notes.txt` and kept the results that passed `result.startswith("key=")`.

```text
20 quiet windows keep the winter behind thin curtains
[75, 69, 89, 29] key=wT5eCG3vV7mH2rZpQs8x
```

Only line 20 produced the full prefix. In `001.png`, `k` scored 1355 against 1219 for the runner-up. Out of curiosity I also tried cosine similarity and the nearest row by Euclidean distance. All three gave the same 24 characters on this line.

## `./flag`

```sh
7z x vault.zip -p'key=wT5eCG3vV7mH2rZpQs8x'
cat flag1.txt
```

Got the first flag from `flag1.txt`.

```text
flag{afterimage_low_bytes_unlocked}
```

The other file in `vault.zip` is `recovered.tar.gz`, the starting point for [AfterImage 2](../2/README.en.md).
