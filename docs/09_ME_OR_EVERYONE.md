# Aimed at me, or at everyone?

GreyNoise runs its own worldwide network of sensors. This feature finds out which
of your attackers were **not** seen there.

```powershell
.venv\Scripts\python compare.py
```

It covers the last 14 days, which is as far back as a free sensor account can
look. The result appears on each group under **Aimed at me, or at everyone?** and
on the **New to me** page. Once it has worked, `archive.py` repeats it daily.

## If GreyNoise refuses your key

GreyNoise lets free sensor owners compare on its website, but some keys can't do
it from an app. If you see "403":

1. Sign in at https://viz.greynoise.io and open **Observe**, then **Compare**.
2. Keep your own workspace on the left and **Global Observation Grid** on the right.
3. Type `last_seen:14d` in the search bar and press **Compare**.
4. Under **Unique IP Addresses**, press **Export**.
5. Run this with the file you downloaded:

```powershell
.venv\Scripts\python compare.py --file "C:\Users\you\Downloads\file.csv"
```

A comparison from a file is not repeated by itself.

## What the answers mean

| Answer | Meaning |
|---|---|
| Aimed at everyone | 20% or fewer of the group's addresses were seen only by you |
| Mixed | Between 20% and 80% |
| Mostly seen only by you | 80% or more |
| Not checked | The addresses are too new, or were last seen before the period |

## Be careful with "seen only by you"

It doesn't prove that you were chosen. Other explanations:

- The attacker rented the address recently and has not used it widely.
- They target one product, such as Palo Alto VPNs, wherever they find it, and
  GreyNoise's sensors were not in their path.
- The group has only a few addresses, so the percentage means little.

Use it to decide what to look at first, together with the pages and tools.

"Also seen elsewhere" is worked out: the address reached your sensor in the same
period and is not on GreyNoise's list of addresses unique to you.
