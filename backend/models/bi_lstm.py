import torch
import torch.nn as nn


class BiLSTMEncoder(nn.Module):
  def __init__(
    self,
    vocab_size: int = 5000,
    embed_dim: int = 64,
    hidden_dim: int = 64,
    num_layers: int = 1,
    dropout: float = 0.1
  ) -> None:
    super().__init__()
    self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
    self.lstm = nn.LSTM(
      input_size=embed_dim,
      hidden_size=hidden_dim,
      num_layers=num_layers,
      batch_first=True,
      dropout=dropout if num_layers > 1 else 0.0,
      bidirectional=True
    )
    self.output_dim = hidden_dim * 2

  def forward(self, token_ids: torch.Tensor) -> torch.Tensor:
    embedded = self.embedding(token_ids)
    _, (hidden, _) = self.lstm(embedded)
    forward_hidden = hidden[-2]
    backward_hidden = hidden[-1]
    encoded = torch.cat([forward_hidden, backward_hidden], dim=1)
    return encoded
