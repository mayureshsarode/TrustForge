# How TrustForge is measured

| File | What it is |
|---|---|
| `train_message_model.py` | Trains the scam-message model and writes `message_model_results.json` |
| `message_model_results.json` | Results on real messages the model never saw |
| `messages_v1.tsv`, `messages_v2.tsv` | 160 messages we wrote (English, Hindi, Marathi) |
| `run_messages.py` | Sends those messages to the running app |
| `v1_baseline.txt`, `v2_baseline.txt` | App results before the rules were improved |

**Quote the results on the 1,000 real messages.** The rules were improved using the 160 messages above, so a
perfect score on those shows that nothing broke. It is not the accuracy to expect on new messages.

The real test messages are mostly English and many are not Indian, with some links and numbers masked.
Labels in our own files were written by an AI assistant and still need checking by the team.

Data (CC BY 4.0), placed in `data/` and not stored in Git:
[Kavach India Scam SMS](https://huggingface.co/datasets/rajehsravi332/kavach-india-scam-sms) (real messages gathered
from Agarwal et al. 2025, Mishra and Soni 2022, and Nahapetyan et al. 2024) and
[Indian Scam SMS](https://huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited) (synthetic, training only).
