"""A pure-Python multilayer perceptron with modern training components.

The first version used plain gradient descent. This one adds He/Kaiming
initialisation, sigmoid/tanh/ReLU/leaky-ReLU/GELU/SiLU activations, trainable
layer normalisation, residual skip blocks for equal-width hidden layers,
optional inverted dropout, bias-corrected Adam/AdamW, gradient-norm clipping,
and constant or cosine-annealed learning rates. Everything stays deterministic
for a given seed and uses only the standard library.

All learned weights remain advisory. The deterministic safety engine, approval
binding, and journal never read them (AGENTS.md rule 8).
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
_GELU_COEFF = math.sqrt(2.0 / math.pi)
_GELU_CUBIC = 0.044715
_LAYER_NORM_EPS = 1e-5
MODEL_FORMAT_VERSION = 3
_ACTIVATIONS = {"sigmoid", "tanh", "relu", "leaky_relu", "gelu", "silu"}


def _sigmoid(value: float) -> float:
    if value >= 0:
        z = math.exp(-value)
        return 1.0 / (1.0 + z)
    z = math.exp(value)
    return z / (1.0 + z)


def _gelu(value: float) -> float:
    inner = _GELU_COEFF * (value + _GELU_CUBIC * value * value * value)
    return 0.5 * value * (1.0 + math.tanh(inner))


def _activation(name: str, value: float) -> float:
    if name == "tanh":
        return math.tanh(value)
    if name == "relu":
        return value if value > 0.0 else 0.0
    if name == "leaky_relu":
        return value if value > 0.0 else _RELU_SLOPE * value
    if name == "gelu":
        return _gelu(value)
    if name == "silu":
        return value * _sigmoid(value)
    return _sigmoid(value)


def _activation_deriv(name: str, value: float) -> float:
    """Derivative at the pre-activation value ``value``."""
    if name == "tanh":
        return 1.0 - math.tanh(value) ** 2
    if name == "relu":
        return 1.0 if value > 0.0 else 0.0
    if name == "leaky_relu":
        return 1.0 if value > 0.0 else _RELU_SLOPE
    if name == "gelu":
        inner = _GELU_COEFF * (value + _GELU_CUBIC * value * value * value)
        tanh_inner = math.tanh(inner)
        sech2 = 1.0 - tanh_inner * tanh_inner
        d_inner = _GELU_COEFF * (1.0 + 3.0 * _GELU_CUBIC * value * value)
        return 0.5 * (1.0 + tanh_inner) + 0.5 * value * sech2 * d_inner
    if name == "silu":
        sig = _sigmoid(value)
        return sig + value * sig * (1.0 - sig)
    sig = _sigmoid(value)
    return sig * (1.0 - sig)


def _normalise(
    values: list[float], gamma: list[float], beta: list[float], eps: float
) -> tuple[list[float], list[float], float]:
    count = len(values)
    mean = sum(values) / count
    variance = sum((value - mean) ** 2 for value in values) / count
    inv_std = 1.0 / math.sqrt(variance + eps)
    norm = [(value - mean) * inv_std for value in values]
    return [norm[index] * gamma[index] + beta[index] for index in range(count)], norm, inv_std


def _normalise_backward(
    d_out: list[float], norm: list[float], inv_std: float, gamma: list[float]
) -> tuple[list[float], list[float], list[float]]:
    count = len(d_out)
    d_norm = [d_out[index] * gamma[index] for index in range(count)]
    grad_gamma = [d_out[index] * norm[index] for index in range(count)]
    grad_beta = list(d_out)
    sum_d = sum(d_norm)
    sum_dn = sum(d_norm[index] * norm[index] for index in range(count))
    d_z = [
        inv_std * (d_norm[index] - sum_d / count - norm[index] * sum_dn / count)
        for index in range(count)
    ]
    return d_z, grad_gamma, grad_beta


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
        layer_norm: bool = False,
        residual: bool = False,
        dropout: float = 0.0,
    ) -> None:
        if len(layer_sizes) < 2:
            raise ValueError("MLP needs at least an input and an output layer")
        if any(size < 1 for size in layer_sizes):
            raise ValueError("layer sizes must be positive")
        if activation not in _ACTIVATIONS:
            raise ValueError(f"unknown activation {activation!r}")
        if optimizer not in {"sgd", "adam"}:
            raise ValueError(f"unknown optimizer {optimizer!r}")
        if learning_rate <= 0:
            raise ValueError("learning rate must be positive")
        if weight_decay < 0:
            raise ValueError("weight decay must not be negative")
        if not (0.0 <= dropout < 0.5):
            raise ValueError("dropout must be in [0, 0.5)")
        self.layer_sizes = list(layer_sizes)
        self.learning_rate = learning_rate
        self.activation = activation
        self.optimizer = optimizer
        self.weight_decay = weight_decay
        self.beta1 = beta1
        self.beta2 = beta2
        self.eps = eps
        self.clip_norm = clip_norm
        self.layer_norm = layer_norm
        self.residual = residual
        self.dropout = dropout
        self.ln_eps = _LAYER_NORM_EPS
        rng = random.Random(seed)  # noqa: S311
        self.seed = seed
        self._rng = random.Random(seed ^ 0x5F3759DF)  # noqa: S311
        self.weights: list[list[list[float]]] = []
        self.biases: list[list[float]] = []
        for left, right in itertools.pairwise(layer_sizes):
            if activation in {"relu", "leaky_relu", "gelu", "silu"}:
                scale = math.sqrt(2.0 / left)
            else:
                scale = math.sqrt(1.0 / left)
            self.weights.append(
                [[rng.uniform(-scale, scale) for _ in range(left)] for _ in range(right)]
            )
            self.biases.append([0.01 for _ in range(right)])
        self.gamma: list[list[float]] = []
        self.beta: list[list[float]] = []
        layer_count = len(self.weights)
        for index, size in enumerate(layer_sizes[1:]):
            if layer_norm and index < layer_count - 1:
                self.gamma.append([1.0 for _ in range(size)])
                self.beta.append([0.0 for _ in range(size)])
            else:
                self.gamma.append([])
                self.beta.append([])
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
        self._m_gamma: list[list[float]] = [[0.0 for _ in layer] for layer in self.gamma]
        self._v_gamma: list[list[float]] = [[0.0 for _ in layer] for layer in self.gamma]
        self._m_beta: list[list[float]] = [[0.0 for _ in layer] for layer in self.beta]
        self._v_beta: list[list[float]] = [[0.0 for _ in layer] for layer in self.beta]

    def _act(self, value: float) -> float:
        return _activation(self.activation, value)

    def _act_deriv(self, value: float) -> float:
        return _activation_deriv(self.activation, value)

    def _use_skip(self, layer_index: int) -> bool:
        if not self.residual:
            return False
        if layer_index <= 0 or layer_index >= len(self.weights) - 1:
            return False
        return self.layer_sizes[layer_index] == self.layer_sizes[layer_index + 1]

    def _forward_cache(
        self,
        inputs: list[float],
        *,
        training: bool = False,
        dropout_rng: random.Random | None = None,
    ) -> tuple[list[list[float]], list[list[float]], list[dict[str, Any]]]:
        if len(inputs) != self.layer_sizes[0]:
            raise ValueError("input size does not match the first layer")
        activations: list[list[float]] = [list(inputs)]
        pre_activations: list[list[float]] = []
        cache: list[dict[str, Any]] = []
        current = list(inputs)
        last = len(self.weights) - 1
        rng = dropout_rng if dropout_rng is not None else self._rng
        for layer_index in range(len(self.weights)):
            z: list[float] = []
            for neuron in range(len(self.weights[layer_index])):
                value = self.biases[layer_index][neuron]
                row = self.weights[layer_index][neuron]
                for j in range(len(current)):
                    value += row[j] * current[j]
                z.append(value)
            pre_activations.append(z)
            if self.layer_norm and layer_index < last:
                u, norm, inv_std = _normalise(
                    z, self.gamma[layer_index], self.beta[layer_index], self.ln_eps
                )
            else:
                u, norm, inv_std = z, None, None
            activated = [self._act(value) for value in u]
            skip = self._use_skip(layer_index)
            if skip:
                activated = [activated[i] + current[i] for i in range(len(activated))]
            mask: list[float] | None = None
            if self.dropout > 0.0 and training and layer_index < last:
                keep = 1.0 - self.dropout
                scale = 1.0 / keep
                mask = [scale if rng.random() < keep else 0.0 for _ in activated]
                activated = [activated[i] * mask[i] for i in range(len(activated))]
            cache.append(
                {
                    "input": list(current),
                    "z": z,
                    "u": u,
                    "norm": norm,
                    "inv_std": inv_std,
                    "skip": skip,
                    "mask": mask,
                }
            )
            current = activated
            activations.append(activated)
        return activations, pre_activations, cache

    def forward(self, inputs: list[float]) -> tuple[list[list[float]], list[list[float]]]:
        activations, pre_activations, _cache = self._forward_cache(inputs, training=False)
        return activations, pre_activations

    def predict(self, inputs: list[float]) -> list[float]:
        activations, _ = self.forward(inputs)
        return list(activations[-1])

    def parameter_count(self) -> int:
        """Total number of trainable scalar weights, biases, and norm parameters."""
        weights = sum(len(row) for layer in self.weights for row in layer)
        biases = sum(len(layer) for layer in self.biases)
        norm_params = sum(len(layer) for layer in self.gamma) + sum(
            len(layer) for layer in self.beta
        )
        return weights + biases + norm_params

    def weights_sha256(self) -> str:
        """Deterministic digest of the live parameters (used in reports and promotion)."""
        payload: dict[str, Any] = {"weights": self.weights, "biases": self.biases}
        if any(self.gamma) or any(self.beta):
            payload["gamma"] = self.gamma
            payload["beta"] = self.beta
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def _backprop(
        self,
        activations: list[list[float]],
        targets: list[float],
        cache: list[dict[str, Any]],
    ) -> tuple[
        list[list[list[float]]],
        list[list[float]],
        list[list[float]],
        list[list[float]],
    ]:
        output = activations[-1]
        if len(targets) != len(output):
            raise ValueError("target size does not match the output layer")
        layer_count = len(self.weights)
        grad_w: list[list[list[float]]] = [
            [[0.0 for _ in row] for row in layer] for layer in self.weights
        ]
        grad_b: list[list[float]] = [[0.0] * len(layer) for layer in self.biases]
        grad_gamma: list[list[float]] = [[0.0] * len(layer) for layer in self.gamma]
        grad_beta: list[list[float]] = [[0.0] * len(layer) for layer in self.beta]
        # dL/da for the current layer's output (before its own activation).
        upstream = [output[index] - targets[index] for index in range(len(output))]
        for layer_index in range(layer_count - 1, -1, -1):
            entry = cache[layer_index]
            mask = entry["mask"]
            if mask is not None:
                active = [upstream[i] * mask[i] for i in range(len(upstream))]
            else:
                active = list(upstream)
            u_values: list[float] = entry["u"]
            d_out = [active[i] * self._act_deriv(u_values[i]) for i in range(len(active))]
            if entry["norm"] is not None:
                d_z, layer_gamma, layer_beta = _normalise_backward(
                    d_out, entry["norm"], entry["inv_std"], self.gamma[layer_index]
                )
                grad_gamma[layer_index] = layer_gamma
                grad_beta[layer_index] = layer_beta
            else:
                d_z = d_out
            layer_input: list[float] = entry["input"]
            for neuron in range(len(self.weights[layer_index])):
                delta = d_z[neuron]
                grad_b[layer_index][neuron] = delta
                layer_grad_w = grad_w[layer_index][neuron]
                for j in range(len(layer_input)):
                    layer_grad_w[j] = delta * layer_input[j]
            if layer_index > 0:
                previous_size = len(self.weights[layer_index - 1])
                layer_weights = self.weights[layer_index]
                next_upstream = [0.0] * previous_size
                for neuron in range(len(d_z)):
                    delta = d_z[neuron]
                    row = layer_weights[neuron]
                    for previous_node in range(previous_size):
                        next_upstream[previous_node] += delta * row[previous_node]
                if entry["skip"]:
                    # The residual adds this layer's input straight to its output.
                    for index in range(previous_size):
                        next_upstream[index] += active[index]
                upstream = next_upstream
        return grad_w, grad_b, grad_gamma, grad_beta

    def _clip(
        self,
        grad_w: list[list[list[float]]],
        grad_b: list[list[float]],
        grad_gamma: list[list[float]],
        grad_beta: list[list[float]],
    ) -> float:
        if self.clip_norm is None:
            return 1.0
        total = 0.0
        for weight_layer in grad_w:
            for row in weight_layer:
                total += sum(value * value for value in row)
        for bias_layer in grad_b:
            total += sum(value * value for value in bias_layer)
        for gamma_layer in grad_gamma:
            total += sum(value * value for value in gamma_layer)
        for beta_layer in grad_beta:
            total += sum(value * value for value in beta_layer)
        norm = math.sqrt(total)
        if norm > self.clip_norm and norm > 0:
            return self.clip_norm / norm
        return 1.0

    def _adam_update(
        self, param: float, grad: float, m: float, v: float, lr: float
    ) -> tuple[float, float, float]:
        new_m = self.beta1 * m + (1.0 - self.beta1) * grad
        new_v = self.beta2 * v + (1.0 - self.beta2) * grad * grad
        m_hat = new_m / (1.0 - self.beta1**self._step)
        v_hat = new_v / (1.0 - self.beta2**self._step)
        update = m_hat / (math.sqrt(v_hat) + self.eps)
        return param - lr * update, new_m, new_v

    def train_one(
        self,
        inputs: list[float],
        targets: list[float],
        *,
        learning_rate: float | None = None,
        sample_weight: float = 1.0,
    ) -> float:
        if len(targets) != self.layer_sizes[-1]:
            raise ValueError("target size does not match the output layer")
        if not math.isfinite(sample_weight) or sample_weight < 0:
            raise ValueError("sample_weight must be finite and non-negative")
        lr = self.learning_rate if learning_rate is None else learning_rate
        activations, _pre_activations, cache = self._forward_cache(
            inputs, training=True, dropout_rng=self._rng
        )
        output = activations[-1]
        grad_w, grad_b, grad_gamma, grad_beta = self._backprop(activations, targets, cache)
        if sample_weight != 1.0:
            self._scale_grads(grad_w, grad_b, grad_gamma, grad_beta, sample_weight)
        scale = self._clip(grad_w, grad_b, grad_gamma, grad_beta)
        loss = sample_weight * 0.5 * sum((output[i] - targets[i]) ** 2 for i in range(len(output)))
        if self.optimizer == "adam":
            self._step += 1
            for layer_index in range(len(self.weights)):
                for neuron in range(len(self.weights[layer_index])):
                    gb = grad_b[layer_index][neuron] * scale
                    (
                        self.biases[layer_index][neuron],
                        self._m_biases[layer_index][neuron],
                        self._v_biases[layer_index][neuron],
                    ) = self._adam_update(
                        self.biases[layer_index][neuron],
                        gb,
                        self._m_biases[layer_index][neuron],
                        self._v_biases[layer_index][neuron],
                        lr,
                    )
                    for j in range(len(self.weights[layer_index][neuron])):
                        gw = grad_w[layer_index][neuron][j] * scale
                        if self.weight_decay:
                            self.weights[layer_index][neuron][j] -= (
                                lr * self.weight_decay * self.weights[layer_index][neuron][j]
                            )
                        (
                            self.weights[layer_index][neuron][j],
                            self._m_weights[layer_index][neuron][j],
                            self._v_weights[layer_index][neuron][j],
                        ) = self._adam_update(
                            self.weights[layer_index][neuron][j],
                            gw,
                            self._m_weights[layer_index][neuron][j],
                            self._v_weights[layer_index][neuron][j],
                            lr,
                        )
                if grad_gamma[layer_index]:
                    for neuron in range(len(self.gamma[layer_index])):
                        gg = grad_gamma[layer_index][neuron] * scale
                        (
                            self.gamma[layer_index][neuron],
                            self._m_gamma[layer_index][neuron],
                            self._v_gamma[layer_index][neuron],
                        ) = self._adam_update(
                            self.gamma[layer_index][neuron],
                            gg,
                            self._m_gamma[layer_index][neuron],
                            self._v_gamma[layer_index][neuron],
                            lr,
                        )
                        gbe = grad_beta[layer_index][neuron] * scale
                        (
                            self.beta[layer_index][neuron],
                            self._m_beta[layer_index][neuron],
                            self._v_beta[layer_index][neuron],
                        ) = self._adam_update(
                            self.beta[layer_index][neuron],
                            gbe,
                            self._m_beta[layer_index][neuron],
                            self._v_beta[layer_index][neuron],
                            lr,
                        )
        else:
            for layer_index in range(len(self.weights)):
                for neuron in range(len(self.weights[layer_index])):
                    self.biases[layer_index][neuron] -= lr * grad_b[layer_index][neuron] * scale
                    for j in range(len(self.weights[layer_index][neuron])):
                        delta = grad_w[layer_index][neuron][j] * scale
                        if self.weight_decay:
                            delta += self.weight_decay * self.weights[layer_index][neuron][j]
                        self.weights[layer_index][neuron][j] -= lr * delta
                if grad_gamma[layer_index]:
                    for neuron in range(len(self.gamma[layer_index])):
                        self.gamma[layer_index][neuron] -= (
                            lr * grad_gamma[layer_index][neuron] * scale
                        )
                        self.beta[layer_index][neuron] -= (
                            lr * grad_beta[layer_index][neuron] * scale
                        )
        return loss

    @staticmethod
    def _scale_grads(
        grad_w: list[list[list[float]]],
        grad_b: list[list[float]],
        grad_gamma: list[list[float]],
        grad_beta: list[list[float]],
        weight: float,
    ) -> None:
        for weight_layer in grad_w:
            for row in weight_layer:
                for index in range(len(row)):
                    row[index] *= weight
        for bias_layer in grad_b:
            for index in range(len(bias_layer)):
                bias_layer[index] *= weight
        for layer in grad_gamma:
            for index in range(len(layer)):
                layer[index] *= weight
        for layer in grad_beta:
            for index in range(len(layer)):
                layer[index] *= weight

    def _epoch_lr(
        self,
        epoch: int,
        epochs: int,
        base_lr: float,
        lr_decay: float,
        lr_schedule: str,
        warmup_epochs: int,
    ) -> float:
        if lr_schedule == "cosine":
            progress = epoch / max(1, epochs - 1)
            factor = 0.5 * (1.0 + math.cos(math.pi * progress))
            if warmup_epochs > 0 and epoch < warmup_epochs:
                factor *= (epoch + 1) / warmup_epochs
            return base_lr * factor
        return base_lr * (lr_decay**epoch)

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
        lr_schedule: str = "constant",
        warmup_epochs: int = 0,
        sample_weights: Sequence[float] | None = None,
    ) -> list[float]:
        if len(xs) != len(ys):
            raise ValueError("xs and ys must have the same length")
        if sample_weights is not None and len(sample_weights) != len(xs):
            raise ValueError("sample_weights must have the same length as xs")
        weights = [1.0] * len(xs) if sample_weights is None else [float(w) for w in sample_weights]
        if any(not math.isfinite(weight) or weight < 0 for weight in weights):
            raise ValueError("sample_weights must be finite and non-negative")
        if epochs < 1:
            raise ValueError("epochs must be positive")
        if not (0.0 < lr_decay <= 1.0):
            raise ValueError("lr_decay must be in (0, 1]")
        if lr_schedule not in {"constant", "cosine"}:
            raise ValueError(f"unknown lr_schedule {lr_schedule!r}")
        if warmup_epochs < 0:
            raise ValueError("warmup_epochs must not be negative")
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
            epoch_lr = self._epoch_lr(epoch, epochs, base_lr, lr_decay, lr_schedule, warmup_epochs)
            epoch_loss = 0.0
            weight_total = 0.0
            for index in order:
                weight = weights[index]
                epoch_loss += self.train_one(
                    list(xs[index]),
                    list(ys[index]),
                    learning_rate=epoch_lr,
                    sample_weight=weight,
                )
                weight_total += weight
            mean_loss = epoch_loss / max(1e-12, weight_total)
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
            "layer_norm": self.layer_norm,
            "residual": self.residual,
            "dropout": self.dropout,
            "ln_eps": self.ln_eps,
            "step": self._step,
            "metadata": self.metadata,
            "weights": self.weights,
            "biases": self.biases,
            "gamma": self.gamma,
            "beta": self.beta,
            "m_weights": self._m_weights,
            "v_weights": self._v_weights,
            "m_biases": self._m_biases,
            "v_biases": self._v_biases,
            "m_gamma": self._m_gamma,
            "v_gamma": self._v_gamma,
            "m_beta": self._m_beta,
            "v_beta": self._v_beta,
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
            layer_norm=bool(payload.get("layer_norm", False)),
            residual=bool(payload.get("residual", False)),
            dropout=float(payload.get("dropout", 0.0)),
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
        gamma = payload.get("gamma")
        beta_params = payload.get("beta")
        if model.layer_norm and isinstance(gamma, list) and isinstance(beta_params, list):
            expected = [
                float(size) if index < len(layer_sizes) - 2 else 0.0
                for index, size in enumerate(layer_sizes[1:])
            ]
            if len(gamma) == len(model.gamma) and all(
                len(gamma[index]) == int(expected[index]) for index in range(len(gamma))
            ):
                model.gamma = gamma
                model.beta = beta_params
        model._step = int(payload.get("step", 0))
        metadata = payload.get("metadata")
        model.metadata = dict(metadata) if isinstance(metadata, dict) else {}
        if "m_weights" in payload:
            model._m_weights = payload["m_weights"]
            model._v_weights = payload["v_weights"]
            model._m_biases = payload["m_biases"]
            model._v_biases = payload["v_biases"]
        if "m_gamma" in payload and len(payload["m_gamma"]) == len(model.gamma):
            model._m_gamma = payload["m_gamma"]
            model._v_gamma = payload["v_gamma"]
            model._m_beta = payload["m_beta"]
            model._v_beta = payload["v_beta"]
        recorded = payload.get("weights_sha256")
        if isinstance(recorded, str) and recorded != model.weights_sha256():
            raise ValueError("model weights do not match the recorded checksum")
        return model

    def numerical_gradient(
        self, inputs: list[float], targets: list[float], epsilon: float = 1e-5
    ) -> list[list[list[float]]]:
        """Numerical gradient for weights, useful for tests (evaluation mode only)."""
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
