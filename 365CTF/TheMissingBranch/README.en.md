# The Missing Branch

365CTF · OSINT

## `./recon`

In `exhibit_017.png`, the bank name and address are obscured. The remaining clues are the launch date, 27 June 1967, the amount dispensed, £10, and a description of the device. It accepted a perforated paper voucher whose holes corresponded to a four-digit PIN. A British comedian attended the launch.

The description sounded like an early cash machine. I started with the date and added the amount and the comedian to the search.

```text
"27 June 1967" cash machine "£10" comedian
```

The results led to a Historic England article about the first working cash machine. It went into service on 27 June 1967 at a Barclays branch in Enfield. The comedian was Reg Varney, shown withdrawing money in a photograph from the launch. The device matched the other clues too. It took a punched paper voucher for a four-digit PIN and dispensed £10. [Photograph of the launch](https://www.gettyimages.co.uk/detail/news-photo/english-actor-reg-varney-makes-the-first-withdrawal-from-a-news-photo/85498557)

## `./history`

The building opened in December 1897 for the London and Provincial Bank. William Gilbee Scott designed it. After a series of bank mergers, the branch became part of Barclays in 1918. Barclays and De La Rue Instruments developed the cash machine under the direction of John Shepherd-Barron. A plaque now marks the spot where it was installed.

## `./flag`

I used the branch name to find the building in the National Heritage List for England. The `Statutory Address` field gives **Barclays Bank, 20 The Town, Enfield, EN2 6LS**. One paragraph in the same entry says `20 The Street`, while both the title and the official address field use `20 The Town`. The building was listed at Grade II on 30 March 2023. The installation of the first working cash machine is among the reasons given for listing it. [Listing entry](https://historicengland.org.uk/listing/the-list/list-entry/1484988)

I took the answer from the `List Entry Number` field.

```text
1484988
```
