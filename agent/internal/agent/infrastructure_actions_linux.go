package agent

import (
	"context"
	"errors"
	"github.com/devshohag/kella/agent/internal/collect"
	"github.com/devshohag/kella/agent/internal/model"
	"github.com/devshohag/kella/agent/internal/storage"
	"os"
	"path/filepath"
	"slices"
	"time"
)

func (a *Agent) changeInfrastructure(ctx context.Context, command model.Command) (string, error) {
	target, uid, control := command.Params["target"], command.Params["uid"], command.Params["controlId"]
	if len(command.Params) != 4 || !collect.KubernetesUID.MatchString(control) || !collect.KubernetesUID.MatchString(command.Params["assetId"]) {
		return "", errors.New("invalid infrastructure command scope")
	}
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	a.infrastructureLock.Lock()
	defer a.infrastructureLock.Unlock()
	switch command.Kind {
	case "pause_rollout", "resume_rollout":
		if a.kubernetes == nil || !slices.Contains(a.cfg.Kubernetes.PauseRollouts, target) {
			return "", errors.New("Deployment rollout is not in local action scope")
		}
		pause := command.Kind == "pause_rollout"
		if err := a.kubernetes.ChangeRollout(ctx, target, uid, control, pause); err != nil {
			return "", err
		}
		if pause {
			return "Deployment rollout paused", nil
		}
		return "Deployment rollout resumed", nil
	case "pause_container", "resume_container":
		if a.cfg.Docker.Socket == "" || !slices.Contains(a.cfg.Docker.PauseContainers, target) || !collect.DockerID.MatchString(uid) {
			return "", errors.New("Docker container is not in local action scope")
		}
		return a.changeDockerPause(ctx, target, uid, control, command.Kind == "pause_container")
	default:
		return "", errors.New("infrastructure command is unsupported")
	}
}

func (a *Agent) changeDockerPause(ctx context.Context, target, uid, control string, pause bool) (string, error) {
	source := collect.OpenDocker(a.cfg.Docker.Socket)
	defer source.Close()
	state, err := source.ContainerState(ctx, uid, target)
	if err != nil {
		return "", err
	}
	path := filepath.Join(a.cfg.StatePath, "docker-pause-"+uid)
	owner, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	owned := string(owner) == control
	if pause {
		if owned && state == "paused" {
			return "Docker container paused", nil
		}
		if state != "running" || (len(owner) != 0 && !owned) {
			return "", errors.New("Docker state or ownership changed")
		}
		if !owned {
			if err := saveDockerControl(path, control); err != nil {
				return "", err
			}
		}
		if err := source.ChangePause(ctx, uid, target, true); err != nil {
			var rejected collect.DockerAPIError
			state, readErr := source.ContainerState(ctx, uid, target)
			if errors.Is(err, collect.ErrDockerStateConflict) || errors.As(err, &rejected) || (readErr == nil && state == "running") {
				_ = os.Remove(path)
			}
			return "", err
		}
		return "Docker container paused", nil
	}
	if !owned {
		if len(owner) == 0 && state != "paused" {
			return "Docker container is already unpaused", nil
		}
		return "", errors.New("Docker pause was not owned by this operation")
	}
	if state == "paused" {
		if err := source.ChangePause(ctx, uid, target, false); err != nil {
			return "", err
		}
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	if err := storage.SyncDirectory(filepath.Dir(path)); err != nil {
		return "", err
	}
	return "Docker pause cleared", nil
}

func saveDockerControl(path, control string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.WriteString(control)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return storage.SyncDirectory(filepath.Dir(path))
}
