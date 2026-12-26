"""A pure-Python multilayer perceptron with Adam and modern activations.

The earlier version used plain gradient descent. This one keeps the same
public surface while adding He initialisation, ReLU/leaky-ReLU/tanh/sigmoid
activations, bias-corrected Adam, optional decoupled weight decay, and a
gradient-norm clip. Everything stays deterministic for a given seed and
standard-library only.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import math
import random
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_RELU_SLOPE = 0.01
_ADAM_BETA1 = 0.9
_ADAM_BETA2 = 0.999
_ADAM_EPS = 1e-8
MODEL_FORMAT_VERSION = 2


def _sigmoid(value: float) -> float:
    if value >= 0:
        z = math.exp(-value)
        return 1.0 / (1.0 + z)
    z = math.exp(value)
    return z / (1.0 + z)


def _activation(name: str, value: float) -> float:
    if name == "tanh":
        return math.tanh(value)
    if name == "relu":
        return value if value > 0.0 else 0.0
    if name == "leaky_relu":
        return value if value > 0.0 else _RELU_SLOPE * value
    return _sigmoid(value)


def _activation_deriv(name: str, activated: float) -> float:
    if name == "tanh":
        return 1.0 - activated * activated
    if name == "relu":
        return 1.0 if activated > 0.0 else 0.0
    if name == "leaky_relu":
        return 1.0 if activated > 0.0 else _RELU_SLOPE
    return activated * (1.0 - activated)


class MLP:
    def __init__(
        self,
        layer_sizes: list[int],
        *,
        seed: int = 0,
        learning_rate: float = 0.001,
        activation: str = "sigmoid",
        optimizer: str = "adam",
        weight_decay: float = 0.0,
        beta1: float = _ADAM_BETA1,
        beta2: float = _ADAM_BETA2,
        eps: float = _ADAM_EPS,
        clip_norm: float | None = 5.0,
    ) -> None:
        if len(layer_sizes) < 2:
            raise ValueError("MLP needs at least an input and an output layer")
        if any(size < 1 for size in layer_sizes):
            raise ValueError("layer sizes must be positive")
        if activation not in {"sigmoid", "tanh", "relu", "leaky_relu"}:
            raise ValueError(f"unknown activation {activation!r}")
        if optimizer not in {"sgd", "adam"}:
            raise ValueError(f"unknown optimizer {optimizer!r}")
        if learning_rate <= 0:
            raise ValueError("learning rate must be positive")
        if weight_decay < 0:
            raise ValueError("weight decay must not be negative")
        self.layer_sizes = list(layer_sizes)
        self.learning_rate = learning_rate
        self.activation = activation
        self.optimizer = optimizer
        self.weight_decay = weight_decay
        self.beta1 = beta1
        self.beta2 = beta2
        self.eps = eps
        self.clip_norm = clip_norm
        rng = random.Random(seed)  # noqa: S311
        self.seed = seed
        self.weights: list[list[list[float]]] = []
        self.biases: list[list[float]] = []
        for left, right in itertools.pairwise(layer_sizes):
            if activation in {"relu", "leaky_relu"}:
                scale = math.sqrt(2.0 / left)
            else:
                scale = math.sqrt(1.0 / left)
            self.weights.append(
                [[rng.uniform(-scale, scale) for _ in range(left)] for _ in range(right)]
            )
            self.biases.append([0.01 for _ in range(right)])
        self.metadata: dict[str, Any] = {}
        self._step = 0
        self._m_weights: list[list[list[float]]] = [
            [[0.0 for _ in row] for row in layer] for layer in self.weights
        ]
        self._v_weights: list[list[list[float]]] = [
            [[0.0 for _ in row] for row in layer] for layer in self.weights
        ]
        self._m_biases: list[list[float]] = [[0.0 for _ in layer] for layer in self.biases]
        self._v_biases: list[list[float]] = [[0.0 for _ in layer] for layer in self.biases]

    def _act(self, value: float) -> float:
        return _activation(self.activation, value)

    def _act_deriv(self, activated: float) -> float:
        return _activation_deriv(self.activation, activated)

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
                row = self.weights[layer_index][neuron]
                for j in range(len(current)):
                    value += row[j] * current[j]
                pre.append(value)
                nxt.append(self._act(value))
            pre_activations.append(pre)
            activations.append(nxt)
            current = nxt
        return activations, pre_activations

    def predict(self, inputs: list[float]) -> list[float]:
        activations, _ = self.forward(inputs)
        return list(activations[-1])

    def parameter_count(self) -> int:
        """Total number of trainable scalar weights and biases."""
        weights = sum(len(row) for layer in self.weights for row in layer)
        biases = sum(len(layer) for layer in self.biases)
        return weights + biases

    def weights_sha256(self) -> str:
        """Deterministic digest of the live weights (used in reports and promotion)."""
        payload = json.dumps(
            {"weights": self.weights, "biases": self.biases},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _backprop(
        self,
        activations: list[list[float]],
        targets: list[float],
    ) -> tuple[list[list[list[float]]], list[list[float]], list[list[float]]]:
        output = activations[-1]
        if len(targets) != len(output):
            raise ValueError("target size does not match the output layer")
        deltas: list[list[float]] = [[0.0] * len(layer) for layer in self.weights]
        # Cross-entropy style output delta for sigmoid matches MSE times the
        # derivative only approximately; using the derivative keeps the
        # generic multi-layer contract and numeric-gradient tests exact.
        deltas[-1] = [
            (output[i] - targets[i]) * self._act_deriv(output[i]) for i in range(len(output))
        ]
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
        grad_w: list[list[list[float]]] = []
        grad_b: list[list[float]] = []
        for layer_index in range(len(self.weights)):
            layer_grad_w: list[list[float]] = []
            layer_grad_b: list[float] = []
            for neuron in range(len(self.weights[layer_index])):
                delta = deltas[layer_index][neuron]
                layer_grad_b.append(delta)
                layer_activation = activations[layer_index]
                layer_grad_w.append(
                    [delta * layer_activation[j] for j in range(len(layer_activation))]
                )
            grad_w.append(layer_grad_w)
            grad_b.append(layer_grad_b)
        return grad_w, grad_b, deltas

    def _clip(self, grad_w: list[list[list[float]]], grad_b: list[list[float]]) -> float:
        if self.clip_norm is None:
            return 1.0
        total = 0.0
        for weight_layer in grad_w:
            for row in weight_layer:
                total += sum(value * value for value in row)
        for bias_layer in grad_b:
            total += sum(value * value for value in bias_layer)
        norm = math.sqrt(total)
        if norm > self.clip_norm and norm > 0:
            return self.clip_norm / norm
        return 1.0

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
        output = activations[-1]
        grad_w, grad_b, _deltas = self._backprop(activations, targets)
        scale = self._clip(grad_w, grad_b)
        loss = 0.5 * sum((output[i] - targets[i]) ** 2 for i in range(len(output)))
        if self.optimizer == "adam":
            self._step += 1
            bias_correction1 = 1.0 - self.beta1**self._step
            bias_correction2 = 1.0 - self.beta2**self._step
            for layer_index in range(len(self.weights)):
                for neuron in range(len(self.weights[layer_index])):
                    gb = grad_b[layer_index][neuron] * scale
                    self._m_biases[layer_index][neuron] = (
                        self.beta1 * self._m_biases[layer_index][neuron] + (1.0 - self.beta1) * gb
                    )
                    self._v_biases[layer_index][neuron] = (
                        self.beta2 * self._v_biases[layer_index][neuron]
                        + (1.0 - self.beta2) * gb * gb
                    )
                    m_hat = self._m_biases[layer_index][neuron] / bias_correction1
                    v_hat = self._v_biases[layer_index][neuron] / bias_correction2
                    update = m_hat / (math.sqrt(v_hat) + self.eps)
                    self.biases[layer_index][neuron] -= lr * update
                    for j in range(len(self.weights[layer_index][neuron])):
                        gw = grad_w[layer_index][neuron][j] * scale
                        self._m_weights[layer_index][neuron][j] = (
                            self.beta1 * self._m_weights[layer_index][neuron][j]
                            + (1.0 - self.beta1) * gw
                        )
                        self._v_weights[layer_index][neuron][j] = (
                            self.beta2 * self._v_weights[layer_index][neuron][j]
                            + (1.0 - self.beta2) * gw * gw
                        )
                        m_hat_w = self._m_weights[layer_index][neuron][j] / bias_correction1
                        v_hat_w = self._v_weights[layer_index][neuron][j] / bias_correction2
                        update_w = m_hat_w / (math.sqrt(v_hat_w) + self.eps)
                        if self.weight_decay:
                            self.weights[layer_index][neuron][j] -= (
                                lr * self.weight_decay * self.weights[layer_index][neuron][j]
                            )
                        self.weights[layer_index][neuron][j] -= lr * update_w
        else:
            for layer_index in range(len(self.weights)):
                for neuron in range(len(self.weights[layer_index])):
                    self.biases[layer_index][neuron] -= lr * grad_b[layer_index][neuron] * scale
                    for j in range(len(self.weights[layer_index][neuron])):
                        delta = grad_w[layer_index][neuron][j] * scale
                        if self.weight_decay:
                            delta += self.weight_decay * self.weights[layer_index][neuron][j]
                        self.weights[layer_index][neuron][j] -= lr * delta
        return loss

    def train(
        self,
        xs: Sequence[Sequence[float]],
        ys: Sequence[Sequence[float]],
        *,
        epochs: int = 100,
        learning_rate: float | None = None,
        shuffle: bool = True,
        seed: int | None = None,
        lr_decay: float = 1.0,
        patience: int | None = None,
        min_delta: float = 1e-7,
    ) -> list[float]:
        if len(xs) != len(ys):
            raise ValueError("xs and ys must have the same length")
        if epochs < 1:
            raise ValueError("epochs must be positive")
        if not (0.0 < lr_decay <= 1.0):
            raise ValueError("lr_decay must be in (0, 1]")
        if patience is not None and patience < 1:
            raise ValueError("patience must be at least 1")
        losses: list[float] = []
        order = list(range(len(xs)))
        rng = random.Random(self.seed if seed is None else seed)  # noqa: S311
        base_lr = self.learning_rate if learning_rate is None else learning_rate
        best_loss = math.inf
        stale_epochs = 0
        for epoch in range(epochs):
            if shuffle:
                rng.shuffle(order)
            epoch_lr = base_lr * (lr_decay**epoch)
            epoch_loss = 0.0
            for index in order:
                epoch_loss += self.train_one(
                    list(xs[index]), list(ys[index]), learning_rate=epoch_lr
                )
            mean_loss = epoch_loss / max(1, len(xs))
            losses.append(mean_loss)
            if patience is not None:
                if mean_loss < best_loss - min_delta:
                    best_loss = mean_loss
                    stale_epochs = 0
                else:
                    stale_epochs += 1
                    if stale_epochs >= patience:
                        break
        return losses

    def evaluate(self, xs: Sequence[Sequence[float]], ys: Sequence[Sequence[float]]) -> float:
        """Return classification accuracy for binary or thresholded targets."""
        if len(xs) != len(ys):
            raise ValueError("xs and ys must have the same length")
        if not xs:
            return 0.0
        correct = 0
        for x, y in zip(xs, ys, strict=True):
            prediction = self.predict(list(x))
            for pred, target in zip(prediction, y, strict=True):
                predicted_bit = 1.0 if pred >= 0.5 else 0.0
                target_bit = 1.0 if target >= 0.5 else 0.0
                if predicted_bit == target_bit:
                    correct += 1
        total = sum(len(y) for y in ys)
        return correct / total if total else 0.0

    def save(self, path: str | Path) -> None:
        payload = {
            "format": MODEL_FORMAT_VERSION,
            "layer_sizes": self.layer_sizes,
            "seed": self.seed,
            "learning_rate": self.learning_rate,
            "activation": self.activation,
            "optimizer": self.optimizer,
            "weight_decay": self.weight_decay,
            "beta1": self.beta1,
            "beta2": self.beta2,
            "eps": self.eps,
            "clip_norm": self.clip_norm,
            "step": self._step,
            "metadata": self.metadata,
            "weights": self.weights,
            "biases": self.biases,
            "m_weights": self._m_weights,
            "v_weights": self._v_weights,
            "m_biases": self._m_biases,
            "v_biases": self._v_biases,
            "parameter_count": self.parameter_count(),
            "weights_sha256": self.weights_sha256(),
        }
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(json.dumps(payload, sort_keys=True, indent=2), encoding="utf-8")
        temporary.replace(target)

    @classmethod
    def load(cls, path: str | Path) -> MLP:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("model file must contain a JSON object")
        layer_sizes = list(payload["layer_sizes"])
        model = cls(
            layer_sizes,
            seed=int(payload["seed"]),
            learning_rate=float(payload["learning_rate"]),
            activation=str(payload["activation"]),
            optimizer=str(payload.get("optimizer", "sgd")),
            weight_decay=float(payload.get("weight_decay", 0.0)),
            beta1=float(payload.get("beta1", _ADAM_BETA1)),
            beta2=float(payload.get("beta2", _ADAM_BETA2)),
            eps=float(payload.get("eps", _ADAM_EPS)),
            clip_norm=(
                None if payload.get("clip_norm") is None else float(payload.get("clip_norm", 5.0))
            ),
        )
        weights = payload["weights"]
        biases = payload["biases"]
        if not isinstance(weights, list) or not isinstance(biases, list):
            raise ValueError("model weights and biases must be lists")
        if len(weights) != len(layer_sizes) - 1 or len(biases) != len(layer_sizes) - 1:
            raise ValueError("model layer count does not match layer_sizes")
        for index, (left, right) in enumerate(itertools.pairwise(layer_sizes)):
            if len(weights[index]) != right or len(biases[index]) != right:
                raise ValueError(f"model layer {index} neuron count does not match layer_sizes")
            if any(len(row) != left for row in weights[index]):
                raise ValueError(f"model layer {index} input width does not match layer_sizes")
        model.weights = weights
        model.biases = biases
        model._step = int(payload.get("step", 0))
        metadata = payload.get("metadata")
        model.metadata = dict(metadata) if isinstance(metadata, dict) else {}
        if "m_weights" in payload:
            model._m_weights = payload["m_weights"]
            model._v_weights = payload["v_weights"]
            model._m_biases = payload["m_biases"]
            model._v_biases = payload["v_biases"]
        recorded = payload.get("weights_sha256")
        if isinstance(recorded, str) and recorded != model.weights_sha256():
            raise ValueError("model weights do not match the recorded checksum")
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
