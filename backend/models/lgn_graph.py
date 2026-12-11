import torch
import torch.nn as nn
import torch.nn.functional as F


class LGNLayer(nn.Module):
  def __init__(self, in_features: int, out_features: int) -> None:
    super().__init__()
    self.linear = nn.Linear(in_features, out_features)

  def forward(self, node_features: torch.Tensor, adjacency: torch.Tensor) -> torch.Tensor:
    identity = torch.eye(adjacency.size(0), device=adjacency.device)
    a_hat = adjacency + identity
    degree = torch.sum(a_hat, dim=1)
    d_inv_sqrt = torch.diag(torch.pow(degree + 1e-8, -0.5))
    normalized = d_inv_sqrt @ a_hat @ d_inv_sqrt
    propagated = normalized @ node_features
    return self.linear(propagated)


class LGNGraphModel(nn.Module):
  def __init__(self, in_features: int = 32, hidden_features: int = 64, out_features: int = 64) -> None:
    super().__init__()
    self.layer1 = LGNLayer(in_features, hidden_features)
    self.layer2 = LGNLayer(hidden_features, out_features)
    self.output_dim = out_features

  def forward(self, node_features: torch.Tensor, adjacency: torch.Tensor) -> torch.Tensor:
    x = F.relu(self.layer1(node_features, adjacency))
    x = F.relu(self.layer2(x, adjacency))
    graph_embedding = x.mean(dim=0, keepdim=True)
    return graph_embedding
