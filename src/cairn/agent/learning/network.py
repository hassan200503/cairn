"""A small multilayer perceptron in pure Python."""

from __future__ import annotations

import itertools
import json
import math
import random
from pathlib import Path


def _sigmoid(value: float) -> float:
    if value >= 0:
        z = math.exp(-value)
        return 1.0 / (1.0 + z)
    z = math.exp(value)
    return z / (1.0 + z)


class MLP:
    def __init__(
        self,
        layer_sizes: list[int],
        *,
        seed: int = 0,
        learning_rate: float = 0.1,
        activation: str = "sigmoid",
    ) -> None:
        if len(layer_sizes) < 2:
            raise ValueError("MLP needs at least an input and an output layer")
        if any(size < 1 for size in layer_sizes):
            raise ValueError("layer sizes must be positive")
        self.layer_sizes = list(layer_sizes)
        self.learning_rate = learning_rate
        self.activation = activation
        rng = random.Random(seed)  # noqa: S311
        self.seed = seed
        self.weights: list[list[list[float]]] = []
        self.biases: list[list[float]] = []
        for left, right in itertools.pairwise(layer_sizes):
            scale = 1.0 / math.sqrt(left)
            self.weights.append(
                [[rng.uniform(-scale, scale) for _ in range(left)] for _ in range(right)]
            )
            self.biases.append([0.0 for _ in range(right)])

    def _act(self, value: float) -> float:
        if self.activation == "tanh":
            return math.tanh(value)
        return _sigmoid(value)

    def _act_deriv(self, activated: float) -> float:
        if self.activation == "tanh":
            return 1.0 - activated * activated
        return activated * (1.0 - activated)

    def forward(self, inputs: list[float]) -> tuple[list[list[float]], list[list[float]]]:
        if len(inputs) != self.layer_sizes[0]:
            raise ValueError("input size does not match the first layer")
        activations: list[list[float]] = [list(inputs)]
        pre_activations: list[list[float]] = []
        current = list(inputs)
        for layer_index in range(len(self.weights)):
            pre: list[float] = []
            nxt: list[float] = []
            for neuron in range(len(self.weights[layer_index])):
                value = self.biases[layer_index][neuron]
                for j in range(len(current)):
                    value += self.weights[layer_index][neuron][j] * current[j]
                pre.append(value)
                nxt.append(self._act(value))
            pre_activations.append(pre)
            activations.append(nxt)
            current = nxt
        return activations, pre_activations

    def predict(self, inputs: list[float]) -> list[float]:
        activations, _ = self.forward(inputs)
        return list(activations[-1])

    def train_one(
        self,
        inputs: list[float],
        targets: list[float],
        *,
        learning_rate: float | None = None,
    ) -> float:
        if len(targets) != self.layer_sizes[-1]:
            raise ValueError("target size does not match the output layer")
        lr = self.learning_rate if learning_rate is None else learning_rate
        activations, _pre_activations = self.forward(inputs)
        # output error
        output = activations[-1]
        deltas: list[list[float]] = [None] * len(self.weights)  # type: ignore[list-item]
        output_delta = [
            (output[i] - targets[i]) * self._act_deriv(output[i]) for i in range(len(output))
        ]
        deltas[-1] = output_delta
        for layer_index in range(len(self.weights) - 2, -1, -1):
            next_delta = deltas[layer_index + 1]
            current_delta: list[float] = []
            for neuron in range(len(self.weights[layer_index])):
                error = 0.0
                for k in range(len(next_delta)):
                    error += next_delta[k] * self.weights[layer_index + 1][k][neuron]
                error *= self._act_deriv(activations[layer_index + 1][neuron])
                current_delta.append(error)
            deltas[layer_index] = current_delta

        for layer_index in range(len(self.weights)):
            for neuron in range(len(self.weights[layer_index])):
                self.biases[layer_index][neuron] -= lr * deltas[layer_index][neuron]
                for j in range(len(activations[layer_index])):
                    self.weights[layer_index][neuron][j] -= (
                        lr * deltas[layer_index][neuron] * activations[layer_index][j]
                    )
        loss = 0.5 * sum((output[i] - targets[i]) ** 2 for i in range(len(output)))
        return loss

    def train(
        self,
        xs: list[list[float]],
        ys: list[list[float]],
        *,
        epochs: int = 100,
        learning_rate: float | None = None,
    ) -> list[float]:
        if len(xs) != len(ys):
            raise ValueError("xs and ys must have the same length")
        losses: list[float] = []
        for _ in range(epochs):
            epoch_loss = 0.0
            for x, y in zip(xs, ys, strict=True):
                epoch_loss += self.train_one(x, y, learning_rate=learning_rate)
            losses.append(epoch_loss / max(1, len(xs)))
        return losses

    def save(self, path: str | Path) -> None:
        payload = {
            "layer_sizes": self.layer_sizes,
            "seed": self.seed,
            "learning_rate": self.learning_rate,
            "activation": self.activation,
            "weights": self.weights,
            "biases": self.biases,
        }
        Path(path).write_text(json.dumps(payload, sort_keys=True, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> MLP:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        model = cls(
            list(payload["layer_sizes"]),
            seed=int(payload["seed"]),
            learning_rate=float(payload["learning_rate"]),
            activation=str(payload["activation"]),
        )
        model.weights = payload["weights"]
        model.biases = payload["biases"]
        return model

    def numerical_gradient(
        self, inputs: list[float], targets: list[float], epsilon: float = 1e-5
    ) -> list[list[list[float]]]:
        """Numerical gradient for weights, useful for tests."""
        grads: list[list[list[float]]] = []
        for layer_index in range(len(self.weights)):
            layer_grad: list[list[float]] = []
            for neuron in range(len(self.weights[layer_index])):
                neuron_grad: list[float] = []
                for j in range(len(self.weights[layer_index][neuron])):
                    original = self.weights[layer_index][neuron][j]
                    self.weights[layer_index][neuron][j] = original + epsilon
                    plus = 0.5 * sum(
                        (self.predict(inputs)[i] - targets[i]) ** 2 for i in range(len(targets))
                    )
                    self.weights[layer_index][neuron][j] = original - epsilon
                    minus = 0.5 * sum(
                        (self.predict(inputs)[i] - targets[i]) ** 2 for i in range(len(targets))
                    )
                    self.weights[layer_index][neuron][j] = original
                    neuron_grad.append((plus - minus) / (2 * epsilon))
                layer_grad.append(neuron_grad)
            grads.append(layer_grad)
        return grads
